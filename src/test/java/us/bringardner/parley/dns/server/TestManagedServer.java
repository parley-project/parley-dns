package us.bringardner.parley.dns.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.Writer;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.core.setting.SettingDescriptor;
import us.bringardner.parley.dns.TestFiles;
import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.logging.testing.ErrorsExpected;
import us.bringardner.parley.net.server.ListenerInfo;
import us.bringardner.parley.net.server.ParleyServer;
import us.bringardner.parley.net.server.ServerManager;

/** The DNS server set up, started and stopped the way an administration tool does it. */
@ErrorsExpected
public class TestManagedServer {

	@TempDir
	static Path tmp;

	private final DnsServer dns = new DnsServer();
	private final ParleyServer server = dns;

	@AfterEach
	public void stop() throws InterruptedException {
		if( server.isRunning() ) {
			server.stop(10_000);
		}
		DnsServer.setShutdown(false);
	}

	private Map<String, String> settings(String zones) throws IOException {
		FileSource dir = TestFiles.newFolder(tmp, "managed");
		try(Writer w = TestFiles.writer(dir.getChild("ms.test.txt"))) {
			w.write("@ IN SOA ns1.ms.test. postmaster.ms.test. ( 1 3600 1800 1209600 300 )\n\tNS ns1\nns1 IN A 10.0.0.53\n");
		}
		Map<String, String> ret = new HashMap<String, String>();
		ret.put(server.propertyName("port"), "0");
		ret.put(server.propertyName("dnsDir"), dir.getAbsolutePath());
		ret.put(server.propertyName("zoneDir"), zones == null ? dir.getAbsolutePath() : zones);
		ret.put(server.propertyName("masterZone"), "ms.test");
		ret.put(server.propertyName("udpProcCount"), "1");
		return ret;
	}

	/** How an administration tool finds it (META-INF/services) */
	@Test
	public void theServerManagerFindsIt() {
		assertTrue(ServerManager.discover().stream()
				.anyMatch(type -> type.getId().equals("DnsServer") && type.newServer() instanceof DnsServer));
	}

	@Test
	public void namesAreTheDnsSettings() {
		assertEquals("dns", server.getShortName());
		assertEquals(DnsServer.PROP_ZONE_DIR, server.propertyName("zoneDir"));
		List<String> keys = server.getSettingDescriptors().stream().map(SettingDescriptor::getKey).collect(Collectors.toList());
		assertTrue(keys.containsAll(List.of("port", "bindAddress", "dataStore", "zoneDir", "tcpMaxConnections")), keys.toString());
		assertFalse(keys.contains("loginRequired"), keys.toString());
		assertEquals(keys.size(), keys.stream().distinct().count(), keys.toString());
		for(SettingDescriptor d : server.getSettingDescriptors()) {
			assertEquals(null, d.check(d.getDefaultValue()), d.getKey());
		}
	}

	@Test
	public void badValuesAreReported() {
		assertEquals(1, server.validateSettings(Map.of(server.propertyName("tcpMaxConnections"), "many")).size());
	}

	@Test
	public void appliedSettingsAreUsedAndTheServerCanBeStartedAgain() throws Exception {
		server.applySettings(settings(null));
		assertEquals(null, System.getProperty(DnsServer.PROP_ZONE_DIR), "settings belong to the server, not the process");
		for(int run = 0; run < 2; run++) {
			server.startAndWait(30_000);
			assertTrue(server.isRunning());
			assertTrue(dns.getZone("ms.test") != null);
			List<String> ports = new ArrayList<String>();
			for(ListenerInfo l : server.getListenerInfo()) {
				assertTrue(l.getPort() > 0, l.toString());
				ports.add(l.getName());
			}
			assertEquals(List.of("udp", "main"), ports);
			assertEquals(0, server.getConnectionCount());
			assertTrue(server.stop(10_000));
			assertFalse(server.isRunning());
			assertTrue(server.getListenerInfo().isEmpty());
		}
	}

	/** A parley-dns.properties left in the settings folder is nothing to a managed server */
	@Test
	public void aManagedServerLeavesTheDefaultFileAlone() throws Exception {
		String marker = "parley.dns.test.leftOver";
		FileSource folder = TestFiles.newFolder(tmp, "conf");
		try(Writer w = TestFiles.writer(folder.getChild("parley-dns.properties"))) {
			w.write(marker + "=read\n");
		}
		DnsServer managed = new DnsServer() {
			@Override
			protected String getSettingsFolder() {
				return folder.getAbsolutePath();
			}
		};
		managed.setReadDefaultSettingsFiles(false);
		managed.applySettings(settings(null));
		try {
			managed.startAndWait(30_000);
			assertEquals(null, managed.getProperty(marker));
		} finally {
			managed.stop(10_000);
			us.bringardner.parley.core.BaseObject.clearSettings();
		}
	}

	@Test
	public void aServerThatCantStartSaysWhy() throws Exception {
		server.applySettings(settings(tmp.resolve("no-such-folder").toString()));
		IOException ex = assertThrows(IOException.class, () -> server.startAndWait(30_000));
		assertTrue(ex.getMessage().contains("no-such-folder"), ex.getMessage());
		assertTrue(server.getStartupError() != null);
		assertFalse(server.isRunning());
	}
}
