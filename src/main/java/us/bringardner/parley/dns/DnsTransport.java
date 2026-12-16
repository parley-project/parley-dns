package us.bringardner.parley.dns;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.util.Arrays;
import java.util.function.Predicate;

import us.bringardner.parley.core.hub.HubFrame;

/**
 * The parts of sending a DNS message that every client here needs: TCP framing (RFC 1035 section
 * 4.2.2) and waiting for a datagram answer. Callers decide what a good answer is.
 */
public final class DnsTransport {

	/** The largest datagram a DNS answer can be. */
	private static final int MAX_DATAGRAM = 65535;

	private DnsTransport() {
	}

	/** A message with the two byte length TCP puts in front of it, in one array so it goes out in one write. */
	public static byte[] frame(byte[] message) {
		byte[] framed = new byte[2 + message.length];
		framed[0] = (byte) (message.length >> 8);
		framed[1] = (byte) message.length;
		System.arraycopy(message, 0, framed, 2, message.length);
		return framed;
	}

	/**
	 * Takes one length-prefixed message off the front of some input (a hub decoder).
	 * @return the message (a byte array) and the number of bytes it took, or null if the whole message is not here yet
	 */
	public static HubFrame decodeFramed(byte[] data, int length) {
		if (length < 2) {
			return null;
		}
		int size = ((data[0] & 0xff) << 8) | (data[1] & 0xff);
		if (length < 2 + size) {
			return null;
		}
		return new HubFrame(Arrays.copyOfRange(data, 2, 2 + size), 2 + size);
	}

	/** The ms left until {@code end}, at least 1 (a socket timeout of 0 would mean forever). */
	public static int remaining(long end) throws SocketTimeoutException {
		long left = end - System.currentTimeMillis();
		if (left <= 0) {
			throw new SocketTimeoutException("Deadline passed");
		}
		return (int) Math.min(Integer.MAX_VALUE, left);
	}

	/**
	 * Wait for an answer datagram.
	 *
	 * @param sock the socket the query was sent from
	 * @param from if not null, datagrams from any other address or port are ignored
	 * @param deadline the time (ms since the epoch) to give up
	 * @param accept looks at a datagram's bytes (only those received); true if it is the answer
	 * @param onRejected called for every datagram that is not the answer; may be null
	 * @return the bytes of the first accepted datagram, or null if {@code deadline} passed
	 */
	public static byte[] udpAwait(DatagramSocket sock, InetSocketAddress from, long deadline, Predicate<byte[]> accept,
			Runnable onRejected) throws IOException {
		byte[] buf = new byte[MAX_DATAGRAM];
		while (true) {
			long remaining = deadline - System.currentTimeMillis();
			if (remaining <= 0) {
				return null;
			}
			sock.setSoTimeout((int) Math.min(Integer.MAX_VALUE, remaining));
			DatagramPacket p = new DatagramPacket(buf, buf.length);
			try {
				sock.receive(p);
			} catch (SocketTimeoutException e) {
				return null;
			}
			byte[] wire = Arrays.copyOf(buf, p.getLength());
			if ((from == null || (from.getAddress().equals(p.getAddress()) && from.getPort() == p.getPort()))
					&& accept.test(wire)) {
				return wire;
			}
			if (onRejected != null) {
				onRejected.run();
			}
		}
	}
}
