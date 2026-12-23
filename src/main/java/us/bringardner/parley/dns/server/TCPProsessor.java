/**
 * <PRE>
 * 
 * Copyright Tony Bringarder 1998, 2025 <A href="http://bringardner.com/tony">Tony Bringardner</A>
 * 
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       <A href="http://www.apache.org/licenses/LICENSE-2.0">http://www.apache.org/licenses/LICENSE-2.0</A>
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *  </PRE>
 *   
 *   
 *	@author Tony Bringardner   
 *
 *
 * ~version~V000.00.05-V000.00.00-
 */
package us.bringardner.parley.dns.server;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import us.bringardner.parley.core.hub.HubConnection;
import us.bringardner.parley.core.hub.HubFrame;
import us.bringardner.parley.core.hub.HubProcessor;
import us.bringardner.parley.dns.ByteBuffer;
import us.bringardner.parley.dns.DnsFormatException;
import us.bringardner.parley.dns.DnsTransport;
import us.bringardner.parley.dns.Message;
import us.bringardner.parley.dns.Tsig;
import us.bringardner.parley.dns.Utility;
import us.bringardner.parley.dns.resolve.QueryData;
import us.bringardner.parley.net.server.ParleyServer;
import us.bringardner.parley.net.server.AbstractEventProcessor;
import us.bringardner.parley.net.IConnection;

/**
 * DNS over TCP (RFC 1035 4.2.2, RFC 7766), served by a parley-net {@link ParleyServer}, so nothing here knows how
 * connections are made: they come from a hub, one {@link HubConnection} each.
 * <p>
 * The server applies the limits:
 * <ul>
 * <li>at most maxConnections connections; one more is closed at once (the client
 *     can retry) rather than queued behind idle ones;</li>
 * <li>at most maxConnectionsPerClient from one address (round 5 #72), so one host
 *     can't take every slot;</li>
 * <li>a connection with no traffic for the idle timeout is closed;</li>
 * <li>a message must arrive within the idle timeout once it has started (round 5
 *     #78): a client that sends a byte now and then is never idle, but it can no
 *     longer hold a slot that way.</li>
 * </ul>
 * Each connection has a {@link Connection} processor. Its messages arrive one at a time, in order, and are answered
 * in that order (recursion, UPDATE and zone transfers may take a while).
 * <p>
 * The static methods are the API DnsServer and the tests use (initTCPProsessor, getLocalPort, shutdownConnections...).
 * {@link #initTCPProsessor} opens the port, so a port that can't be used is an error there; the first TCPProsessor that is run
 * gives the server the DnsServer it answers for. The tcpTimeout setting and the number of reactor threads
 * (parley.dns.tcpProcCount) no longer have a meaning: the hub decides how it reads connections.
 * 
 * Creation date: (8/26/2001 10:41:48 AM)
 * @author Tony Bringardner
 */
public class TCPProsessor extends DnsRequestProcessor implements Runnable {

	/** Default idle timeout (ms). RFC 7766 6.2.3: seconds, not the 2 minutes of RFC 1035. */
	public static final int DEFAULT_IDLE_TIMEOUT = 10_000;

	/** Default maximum number of connections served at once. */
	public static final int DEFAULT_MAX_CONNECTIONS = 64;

	/** Default maximum number of connections from one client address (round 5 #72). */
	public static final int DEFAULT_MAX_CONNECTIONS_PER_CLIENT = 8;

	/** Largest message a 16 bit TCP length prefix can describe. */
	static final int MAX_TCP_MESSAGE = 0xFFFF;

	/** Bytes queued for one client before a sender (e.g. a zone transfer) waits for it to read. */
	static final int MAX_PENDING_WRITE = 256*1024;

	//  The server of the last initTCPProsessor (null after shutdownConnections)
	private static volatile TcpServer nio;
	//  The DnsServer the connections are answered for: set by the first TCPProsessor that runs
	private static volatile DnsServer answering;
	private static volatile int idleTimeout = DEFAULT_IDLE_TIMEOUT;
	private static final AtomicLong rejected = new AtomicLong();

	public static volatile boolean debug = false;

	/**
	 * 
	 * Creation date: (8/26/2001 11:37:51 AM)
	 * @param me int
	 */
	public TCPProsessor(DnsServer svr, int me) {
		server   = svr;
	}

	/** @return the port the server listens on (0 for a port the system chose is the port it got), -1 if it isn't open */
	public static int getLocalPort() {
		TcpServer s = nio;
		return s == null ? -1 : s.getLocalPort();
	}

	/** @return the address the server is bound to, null if it isn't open or is bound to every address */
	public static InetAddress getBindAddress() {
		TcpServer s = nio;
		return s == null ? null : s.getBindAddr();
	}

	public static void initTCPProsessor(int bindPort,int backlog,InetAddress bindAddress, int timeout) throws IOException {
		initTCPProsessor(bindPort, backlog, bindAddress, timeout, DEFAULT_MAX_CONNECTIONS, DEFAULT_IDLE_TIMEOUT);
	}

	public static void initTCPProsessor(int bindPort,int backlog,InetAddress bindAddress, int timeout,
			int maxConnections, int idleTimeoutMs) throws IOException {
		initTCPProsessor(bindPort, backlog, bindAddress, timeout, maxConnections, idleTimeoutMs,
				DEFAULT_MAX_CONNECTIONS_PER_CLIENT, 1);
	}

	public static void initTCPProsessor(int bindPort,int backlog,InetAddress bindAddress, int timeout,
			int maxConnections, int idleTimeoutMs, int maxPerClient, int reactors) throws IOException {
		initTCPProsessor(bindPort, backlog, bindAddress, timeout, maxConnections, idleTimeoutMs, maxPerClient, reactors, null);
	}

	/**
	 * Open the TCP port: the server is running when this returns.
	 *
	 * @param timeout not used (it was the accept timeout of the blocking acceptors)
	 * @param maxConnections most connections served at once
	 * @param idleTimeoutMs a connection with no traffic for this long is closed, and
	 *  a message that has started must be complete within it
	 * @param maxPerClient most connections from one client address, 0 for no limit
	 * @param reactors not used (the hub decides how it reads connections)
	 * @param settings not used
	 * @throws IOException if the port can't be opened
	 * @since 2.0.0
	 */
	public synchronized static void initTCPProsessor(int bindPort,int backlog,InetAddress bindAddress, int timeout,
			int maxConnections, int idleTimeoutMs, int maxPerClient, int reactors,
			us.bringardner.parley.core.BaseObject settings) throws IOException {
		//  A previous server (re-initialization) is shut down first
		shutdownConnections(1000);

		idleTimeout = idleTimeoutMs > 0 ? idleTimeoutMs : DEFAULT_IDLE_TIMEOUT;
		int max = maxConnections > 0 ? maxConnections : DEFAULT_MAX_CONNECTIONS;
		TcpServer s = new TcpServer();
		s.setPort(bindPort);
		s.setBindAddr(bindAddress);
		s.setBacklog(backlog);
		s.setMaxConnections(max);
		s.setMaxConnectionsPerClient(Math.max(0, maxPerClient));
		s.setMaxIdleTime(idleTimeout);
		s.setTcpNoDelay(true);
		s.setServerBusyMessage(null);
		s.setProcessorFactory(ConnectionProcessor::new);
		try {
			s.startAndWait(10000);
		} catch(Exception ex) {
			s.stop();
			throw ex instanceof IOException ? (IOException) ex : new IOException(ex.getMessage(), ex);
		}
		Throwable failure = s.getStartupError();
		if( failure != null || !s.isRunning() ) {
			s.stop();
			if( failure instanceof IOException ) {
				throw (IOException) failure;
			}
			throw new IOException("Can't open the TCP port "+bindPort+(failure == null ? "" : ": "+failure), failure);
		}
		nio = s;
	}

	/** Number of TCP connections being served now. */
	public static int getActiveConnections() {
		TcpServer s = nio;
		return s == null ? 0 : s.getConnectionCount();
	}

	/** The TCP connections being served now, as the server describes them. */
	static java.util.List<us.bringardner.parley.net.server.ParleyConnection> getConnectionList() {
		TcpServer s = nio;
		return s == null ? java.util.Collections.emptyList() : s.getConnectionList();
	}

	/** Connections closed at once because maxConnections (or maxConnectionsPerClient) were already open. */
	public static long getRejected() {
		return rejected.get();
	}

	public static int getIdleTimeout() {
		return idleTimeout;
	}

	/** @return the most connections from one client address, 0 for no limit */
	public static int getMaxConnectionsPerClient() {
		TcpServer s = nio;
		return s == null ? DEFAULT_MAX_CONNECTIONS_PER_CLIENT : s.getMaxConnectionsPerClient();
	}

	/**
	 * Stop accepting connections, close every open one and stop the server.
	 * @return true if everything stopped within ms
	 */
	public static boolean shutdownConnections(long ms) {
		TcpServer s = nio;
		nio = null;
		answering = null;
		if( s == null ) {
			return true;
		}
		try {
			s.stop(Math.max(1, ms), false);
		} catch(InterruptedException ex) {
			Thread.currentThread().interrupt();
			return false;
		}
		return !s.isRunning();
	}

	/**
	 * Stop accepting connections (DnsServer's closeListeners). Open connections are
	 * closed too; {@link #shutdownConnections(long)} waits for that.
	 */
	public static void closeListener() {
		TcpServer s = nio;
		if( s != null ) {
			s.stop();
		}
	}

	/**
	 * The first TCPProsessor that is run gives the server the DnsServer it answers for and returns: the hub's threads
	 * do the work. Another one returns at once.
	 **/
	public void run ()
	{
		TcpServer s = nio;
		if( s == null ) {
			log("Can't run without init");
			setState("No socket, can't run");
			return;
		}
		if( !s.claim() ) {
			setState("Not needed, the server runs in another TCPProsessor");
			return;
		}
		answering = server;
		setState("Running");
	}

	/** Acceptors never answer queries themselves (see Connection). */
	public void sendResponse(Message msg) {
		throw new IllegalStateException("TCPProsessor is an acceptor; responses are sent by Connection");
	}

	/**
	 * Write one length-prefixed DNS message (RFC 1035 4.2.2) to a stream (clients, tests).
	 */
	static void writeMessage(OutputStream out, byte [] data) throws IOException {
		byte [] sz = new byte[2];
		Utility.setShort(sz,0,data.length);
		out.write(sz);
		out.write(data);
		out.flush();
	}

	/** The server: counts rejected connections and sends them nothing. */
	static final class TcpServer extends ParleyServer {

		private final AtomicBoolean claimed = new AtomicBoolean();

		TcpServer() {
			super(0, "DnsTcp");
			setPropertyPrefix("parley.dns.tcp");
		}

		boolean claim() {
			return claimed.compareAndSet(false, true);
		}

		@Override
		protected Admission admit(InetAddress client, Object remote) {
			Admission ret = super.admit(client, remote);
			if( ret != Admission.ADMITTED ) {
				//  No busy message on the DNS port: the connection is just closed
				rejected.incrementAndGet();
			}
			return ret;
		}

		@Override
		public byte[] getBusyReply(us.bringardner.parley.core.hub.HubListener listener) {
			return new byte[0];
		}
	}

	/**
	 * The server's processor of one TCP connection. {@link Connection} does the DNS work and is a request processor
	 * already, so the events are passed on to it.
	 */
	private static final class ConnectionProcessor extends AbstractEventProcessor {

		private static final long serialVersionUID = 1L;

		private transient Connection dns;

		@Override
		public void setConnection(IConnection connection) {
			super.setConnection(connection);
			dns = new Connection(answering, getHubConnection());
			getHubConnection().setDecoder(dns.watch);
		}

		@Override
		public void onConnect(HubConnection connection) {
			dns.onConnect(connection);
		}

		@Override
		public void onMessage(HubConnection connection, Object message) {
			dns.onMessage(connection, message);
		}

		@Override
		public void onDeadline(HubConnection connection) {
			dns.onDeadline(connection);
		}

		@Override
		public void onError(HubConnection connection, Throwable error) {
			dns.onError(connection, error);
		}

		@Override
		public void onClose(HubConnection connection) {
			dns.onClose(connection);
		}
	}

	/**
	 * Splits the input into DNS messages (the two byte length first) and watches how long a message that has started
	 * takes to arrive.
	 */
	private static final class FrameWatch implements us.bringardner.parley.core.hub.HubDecoder {
		private final HubConnection connection;
		private volatile long partialSince;

		FrameWatch(HubConnection connection) {
			this.connection = connection;
		}

		@Override
		public HubFrame decode(byte[] data, int length) {
			HubFrame frame = DnsTransport.decodeFramed(data, length);
			long now = System.currentTimeMillis();
			if( frame != null ) {
				//  the rest of the input, if any, is the start of the next message
				partialSince = length > frame.getConsumed() ? now : 0;
			} else if( partialSince == 0 && length > 0 ) {
				partialSince = now;
			}
			long since = partialSince;
			if( since != 0 ) {
				connection.setDeadline(since+idleTimeout);
			} else {
				connection.setDeadline(0);
			}
			return frame;
		}

		boolean isLate() {
			long since = partialSince;
			return since != 0 && System.currentTimeMillis() >= since+idleTimeout-50;
		}
	}

	/**
	 * Serves one TCP connection: its messages arrive one at a time, in order.
	 */
	static final class Connection extends DnsRequestProcessor implements HubProcessor {

		private final HubConnection conn;
		private final FrameWatch watch;
		private final InetAddress client;
		//  Set after a malformed message: frames already read are not processed
		private volatile boolean closing;

		Connection(DnsServer svr, HubConnection conn) {
			this.server = svr;
			this.conn = conn;
			this.watch = new FrameWatch(conn);
			InetAddress a = null;
			try {
				a = InetAddress.getByName(conn.getRemoteHost());
			} catch(IOException ex) {
				// no address
			}
			this.client = a;
		}

		@Override
		public void onConnect(HubConnection connection) {
			if( DnsServer.isDebug() ) {
				log(() -> "New TCP Connection from "+client);
			}
			setState("Connected", client);
			if( server == null ) {
				//  no DnsServer to answer for yet
				connection.close();
			}
		}

		@Override
		public void onMessage(HubConnection connection, Object message) {
			if( closing ) {
				return;
			}
			if( DnsServer.isShutdown() || server == null ) {
				connection.close();
				return;
			}
			byte [] data = (byte[]) message;
			if( data.length < 12 ) {
				//  Smaller than a DNS header: framing is broken
				connection.close();
				return;
			}
			ByteBuffer buf = new ByteBuffer(data);
			try {
				if ( debug ) {
					buf.dump();
				}
				Message msg = new Message(buf);
				QueryData query = new QueryData(client,-1,msg);
				query.setWire(data);
				process(query);
			} catch(DnsFormatException ex) {
				// Malformed message: answer FORMERR and drop the connection
				// (framing can't be trusted after a bad message).
				if( DnsServer.isDebug() ) {
					log(() -> "Malformed TCP message from "+client+" "+ex.getMessage());
				}
				closing = true;
				connection.pauseReading();
				sendFormatError(data);
				connection.closeAfterFlush();
			} catch(StackOverflowError ex) {
				log(() -> "StackOverflowError processing TCP message from "+client);
				connection.close();
			} catch(RuntimeException ex) {
				log("Unexpected exception in TCP connection from "+client,ex);
				if( UDPProsessor.dumpBuf != null ) {
					ex.printStackTrace(UDPProsessor.dumpBuf);
					UDPProsessor.dumpBuf.println("TCP Exception "+client);
					buf.dump(UDPProsessor.dumpBuf);
				}
				connection.close();
			}
		}

		/** A message that started to arrive did not finish within the idle time: the slot is not held for it */
		@Override
		public void onDeadline(HubConnection connection) {
			if( watch.isLate() ) {
				log(() -> "TCP client "+client+" did not finish a message in time, closing");
				connection.close();
			}
		}

		@Override
		public void onError(HubConnection connection, Throwable error) {
			if( DnsServer.isDebug() ) {
				log("TCP connection from "+client+" failed", error);
			}
		}

		@Override
		public void onClose(HubConnection connection) {
			setState("Closed", client);
		}

		/**
		 * Reply FORMERR to a TCP request that could not be parsed.
		 */
		private void sendFormatError(byte [] data) {
			byte [] reply = UDPProsessor.buildFormatError(data, data == null ? 0 : data.length);
			if( reply != null ) {
				write(reply);
			}
		}

		public void sendResponse(Message msg) {
			if( msg != null ) {
				Tsig.Session tsig = currentTsig;
				byte [] wire = msg.toByteArray(MAX_TCP_MESSAGE - (tsig == null ? 0 : tsig.reserve()));
				if( tsig != null ) {
					wire = tsig.signResponse(wire);
				}
				if( write(wire) && UDPProsessor.dumpBuf != null ) {
					UDPProsessor.dumpBuf.println("TCP("+client+")->"+msg.toSmallString());
				}
			}
		}

		/**
		 * Queue one message. A client that doesn't read (a zone transfer to a slow or
		 * stalled peer) makes the sender wait here; one that reads nothing for the idle
		 * timeout is disconnected, so a handler thread isn't held for ever.
		 * @return true if the message was queued
		 */
		private boolean write(byte [] wire) {
			HubConnection c = conn;
			try {
				c.write(DnsTransport.frame(wire));
			} catch(IOException ex) {
				//  closed by the client, the idle timeout or shutdown
				return false;
			}
			long pending = c.getPendingBytes();
			long since = System.currentTimeMillis();
			try {
				while( pending > MAX_PENDING_WRITE && c.isOpen() ) {
					Thread.sleep(2);
					long now = c.getPendingBytes();
					if( now < pending ) {
						since = System.currentTimeMillis();
					} else if( System.currentTimeMillis()-since > idleTimeout ) {
						log(() -> "TCP client "+client+" stopped reading, closing");
						c.close();
						return false;
					}
					pending = now;
				}
			} catch(InterruptedException ex) {
				//  shutdown
				Thread.currentThread().interrupt();
				c.close();
				return false;
			}
			return true;
		}
	}
}
