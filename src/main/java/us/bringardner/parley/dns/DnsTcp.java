package us.bringardner.parley.dns;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import us.bringardner.parley.core.hub.Hub;
import us.bringardner.parley.core.hub.HubConnectSettings;
import us.bringardner.parley.core.hub.HubConnection;
import us.bringardner.parley.core.hub.HubOwner;
import us.bringardner.parley.core.hub.HubProcessor;
import us.bringardner.parley.core.hub.Hubs;

/**
 * A DNS client's TCP connection (RFC 1035 section 4.2.2): messages go out with their two byte length and come back one at a
 * time. The connection is made by a hub, so nothing here knows how. The hub is shared by the open connections and closed with the
 * last of them, so no thread outlives its use.
 */
public final class DnsTcp implements AutoCloseable {

	private static final Object LOCK = new Object();
	private static Hub hub;
	private static int users;

	private static final Object EOF = new Object();

	private final HubConnection connection;
	private final BlockingQueue<Object> received = new LinkedBlockingQueue<>();
	private final AtomicBoolean closed = new AtomicBoolean();

	private DnsTcp(HubConnection connection) {
		this.connection = connection;
	}

	/**
	 * @param server where to connect
	 * @param end the time (ms since the epoch) to give up
	 * @throws SocketTimeoutException if {@code end} passes before the connection is made
	 * @throws IOException if it can't be made
	 */
	public static DnsTcp open(InetSocketAddress server, long end) throws IOException {
		return open(server, end, null, 0);
	}

	/**
	 * @param localAddress the local address to connect from, null for the system's choice
	 * @param localPort the local port to connect from, 0 for the system's choice
	 */
	public static DnsTcp open(InetSocketAddress server, long end, String localAddress, int localPort) throws IOException {
		int ms = DnsTransport.remaining(end);
		if (server.getAddress() == null) {
			throw new java.net.UnknownHostException(server.getHostString());
		}
		Hub h = acquire();
		DnsTcp[] made = new DnsTcp[1];
		try {
			HubConnection c = h.connect(new HubConnectSettings(server.getAddress().getHostAddress(), server.getPort())
					.connectTimeout(ms).local(localAddress, localPort).factory(connection -> {
						connection.setDecoder(DnsTransport::decodeFramed);
						return new Reader(made);
					}));
			DnsTcp ret = new DnsTcp(c);
			synchronized (made) {
				made[0] = ret;
				made.notifyAll();
			}
			return ret;
		} catch (IOException | RuntimeException e) {
			release();
			throw e;
		}
	}

	private static Hub acquire() throws IOException {
		synchronized (LOCK) {
			if (hub == null) {
				hub = Hubs.create(new HubOwner() {
				});
			}
			users++;
			return hub;
		}
	}

	private static void release() {
		Hub toClose = null;
		synchronized (LOCK) {
			if (--users == 0) {
				toClose = hub;
				hub = null;
			}
		}
		if (toClose != null) {
			toClose.close();
		}
	}

	/** Feeds what the connection reads to the DnsTcp that owns it (which is made once connect returns). */
	private static final class Reader implements HubProcessor {
		private final DnsTcp[] owner;

		Reader(DnsTcp[] owner) {
			this.owner = owner;
		}

		private DnsTcp owner() {
			synchronized (owner) {
				while (owner[0] == null) {
					try {
						owner.wait(2000);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
						return null;
					}
					if (owner[0] == null) {
						return null;
					}
				}
				return owner[0];
			}
		}

		@Override
		public void onMessage(HubConnection c, Object message) {
			DnsTcp o = owner();
			if (o != null) {
				o.received.add(message);
			}
		}

		@Override
		public void onClose(HubConnection c) {
			DnsTcp o = owner();
			if (o != null) {
				o.received.add(EOF);
			}
		}
	}

	/** Send one message, with its length in front of it, in one write. */
	public void send(byte[] message) throws IOException {
		connection.write(DnsTransport.frame(message));
	}

	/**
	 * Read the next message, giving up at {@code end}.
	 * @throws SocketTimeoutException if {@code end} passes
	 * @throws IOException if the connection ended before a whole message
	 */
	public byte[] read(long end) throws IOException {
		long left = end - System.currentTimeMillis();
		Object next;
		try {
			next = received.poll(Math.max(1, left), TimeUnit.MILLISECONDS);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new java.io.InterruptedIOException("Interrupted reading a DNS message");
		}
		if (next == null) {
			throw new SocketTimeoutException("Deadline passed");
		}
		if (next == EOF) {
			received.add(EOF);
			throw new IOException("Unexpected EOF reading a DNS message");
		}
		return (byte[]) next;
	}

	@Override
	public void close() {
		if (closed.compareAndSet(false, true)) {
			try {
				connection.close();
			} finally {
				release();
			}
		}
	}
}
