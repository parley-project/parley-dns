package us.bringardner.parley.dns.server;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** A DNS server can't start without a data store, and finds relative paths in it */
public class TestDataStore {

	private static DnsServer server() {
		DnsServer ret = new DnsServer();
		ret.setPort(0);
		ret.setBindAddr(InetAddress.getLoopbackAddress());
		return ret;
	}

	@Test
	public void doesNotStartWithoutOne() {
		String saved = System.clearProperty("parley.dns.dataStore");
		DnsServer server = server();
		try {
			IOException e = assertThrows(IOException.class, () -> server.startAndWait(10_000));
			assertTrue(e.getMessage().contains("parley.dns.dataStore"), e.getMessage());
		} finally {
			server.stop();
			if( saved != null ) {
				System.setProperty("parley.dns.dataStore", saved);
			}
		}
	}

	@Test
	public void zoneFolderIsInTheDataStore(@TempDir Path dir) throws Exception {
		Path zones = Files.createDirectory(dir.resolve("zones"));
		Files.writeString(zones.resolve("store.test.txt"), "$ORIGIN store.test.\n$TTL 300\n"
				+"@ IN SOA ns1.store.test. admin.store.test. 1 3600 600 86400 300\n@ IN NS ns1.store.test.\nns1 IN A 127.0.0.1\n");
		DnsServer server = server();
		server.setDataStoreLocation(dir.toString());
		server.applySettings(Map.of(DnsServer.PROP_DEFAULT_ZONE, "store.test"));
		try {
			server.startAndWait(10_000);
			assertNotNull(server.getZone("store.test"));
		} finally {
			server.stopAndWait(10_000);
		}
	}
}
