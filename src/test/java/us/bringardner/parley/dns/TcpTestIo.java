package us.bringardner.parley.dns;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;

/** A raw socket's side of DNS over TCP, for tests that play a client or a server by hand. */
public final class TcpTestIo {

	private TcpTestIo() {
	}

	/** Read one length-prefixed message from a socket, giving up at {@code end}. */
	public static byte[] readFramed(Socket sock, long end) throws IOException {
		InputStream in = sock.getInputStream();
		byte[] size = new byte[2];
		readFully(sock, in, size, end);
		byte[] message = new byte[((size[0] & 0xff) << 8) | (size[1] & 0xff)];
		readFully(sock, in, message, end);
		return message;
	}

	private static void readFully(Socket sock, InputStream in, byte[] ba, long end) throws IOException {
		int pos = 0;
		while (pos < ba.length) {
			sock.setSoTimeout(DnsTransport.remaining(end));
			int cnt = in.read(ba, pos, ba.length - pos);
			if (cnt == -1) {
				throw new IOException("Unexpected EOF reading a DNS message");
			}
			pos += cnt;
		}
	}
}
