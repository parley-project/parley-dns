package us.bringardner.parley.dns.server;

import java.io.IOException;
import java.net.InetAddress;

/**
 * A DnsServer that runs only its TCP side: the test adds the zones and runs any UDP processors itself.
 */
public class TcpTestServer extends DnsServer {

	@Override
	protected void startServices() {
	}

	@Override
	protected void stopServices() {
	}

	/** Start listening; the server is accepting when this returns. */
	public void listen(InetAddress address, int port) throws IOException {
		setBindAddr(address);
		setPort(port);
		startAndWait(10_000);
	}

	/** Stop listening, and leave the JVM's shutdown flag clear. */
	public void unlisten() {
		boolean was = DnsServer.isShutdown();
		try {
			if( !stop(5_000) ) {
				throw new IllegalStateException("The server did not stop");
			}
		} catch(InterruptedException e) {
			Thread.currentThread().interrupt();
		}
		DnsServer.setShutdown(was);
	}
}
