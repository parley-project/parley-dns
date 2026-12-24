package us.bringardner.parley.dns.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import us.bringardner.parley.dns.TestFiles;
import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.net.server.FileUserRegistry;
import us.bringardner.parley.json.PlainJson;
import us.bringardner.parley.net.server.WebInterface;

/** The domains of the user registry, the default records file, and switching a domain's use of it. */
public class TestDefaultRecords {

	@TempDir
	static java.nio.file.Path tmp;

	private FileSource dir;
	private FileSource zones;
	private FileSource users;
	private DnsServer server;
	private WebInterface web;
	private final Map<String, String> saved = new LinkedHashMap<>();

	/** A server with a registry of two domains and nothing else: no zone folder, no default records, no primary domain */
	private void start(String fileSystem) throws Exception {
		dir = TestFiles.newFolder(TestFiles.folder(fileSystem, tmp), "defaults");
		zones = dir.getChild("zones");
		users = dir.getChild("users.properties");
		TestFiles.write(users, "domain: one.test ,\ndomain: Two.Test ,\ndomain: localhost ,\n");
		set(DnsServer.PROP_ZONE_DIR, TestFiles.setting(zones));
		set(DnsServer.PROP_SHARED_ZONE, TestFiles.setting(dir.getChild("shared.zone")));
		set(DnsServer.PROP_DEFAULT_ZONE, null);
		set(DnsServer.PROP_DOMAIN_LIST + ".file", null);
		FileUserRegistry registry = new FileUserRegistry();
		registry.initialize(users);
		server = new DnsServer();
		server.setUserRegistry(registry);
		server.loadZones();
		web = server.getWebInterface();
	}

	private void set(String key, String value) {
		saved.put(key, System.getProperty(key));
		if (value == null) {
			System.clearProperty(key);
		} else {
			System.setProperty(key, value);
		}
	}

	@AfterEach
	public void cleanup() {
		if (server != null) {
			server.stop();
		}
		saved.forEach((k, v) -> {
			if (v == null) {
				System.clearProperty(k);
			} else {
				System.setProperty(k, v);
			}
		});
	}

	private Map<String, Object> get(String path) throws Exception {
		return PlainJson.parseObject(web.call("GET", path, null, "alice"));
	}

	private Map<String, Object> post(String path, Object... body) throws Exception {
		Map<String, Object> m = new LinkedHashMap<>();
		for (int i = 0; i < body.length; i += 2) {
			m.put((String) body[i], body[i + 1]);
		}
		return PlainJson.parseObject(web.call("POST", path, PlainJson.write(m), "alice"));
	}

	@SuppressWarnings("unchecked")
	private static List<String> records(Map<String, Object> zone) {
		List<String> ret = new ArrayList<>();
		for (Map<String, Object> r : (List<Map<String, Object>>) zone.get("records")) {
			ret.add(r.get("name") + " " + r.get("type") + " " + r.get("data") + (Boolean.TRUE.equals(r.get("inherited")) ? " *" : ""));
		}
		return ret;
	}

	private static long serial(Map<String, Object> zone) {
		return ((Number) zone.get("serial")).longValue();
	}

	private void addDefault(String name, String data) throws Exception {
		post("/shared/add", "name", name, "type", "A", "ttl", "600", "values", List.of(data));
	}

	@org.junit.jupiter.api.Test
	public void withNoSettingTheFileIsMadeInTheDataStore() throws Exception {
		start(TestFiles.LOCAL);
		server.stop();
		assertTrue(dir.getChild("shared.zone").delete());
		set(DnsServer.PROP_SHARED_ZONE, null);
		set("parley.dns.dataStore", TestFiles.setting(dir));
		set("parley.dns.port", "0");
		FileUserRegistry registry = new FileUserRegistry();
		registry.initialize(users);
		server = new DnsServer();
		server.setUserRegistry(registry);
		server.startAndWait(30_000);
		assertTrue(dir.getChild("shared.zone").exists(), "made: " + server.getZoneErrors());
		assertNotNull(server.getZone("one.test"), server.getZoneErrors().toString());
	}

	@ParameterizedTest
	@ValueSource(strings = { TestFiles.LOCAL, TestFiles.MEMORY })
	public void theRegistrysDomainsAreServedFromTheDefaultRecords(String fs) throws Exception {
		start(fs);
		assertTrue(server.getZoneErrors().isEmpty(), server.getZoneErrors().toString());
		assertTrue(dir.getChild("shared.zone").exists(), "made");
		assertNotNull(server.getZone("one.test"));
		assertNotNull(server.getZone("two.test"));
		assertNull(server.getZone("localhost"));
		addDefault("www", "10.0.0.80");
		assertTrue(records(get("/zones/one.test")).contains("www.one.test A 10.0.0.80 *"));

		// a domain added to the system, and one removed
		TestFiles.write(users, "domain: one.test ,\ndomain: three.test ,\n");
		post("/reload");
		assertNotNull(server.getZone("three.test"));
		assertNull(server.getZone("two.test"));
	}

	@ParameterizedTest
	@ValueSource(strings = { TestFiles.LOCAL, TestFiles.MEMORY })
	public void theDefaultRecordsCanBeSwitchedOffAndOn(String fs) throws Exception {
		start(fs);
		addDefault("www", "10.0.0.80");
		addDefault("@", "10.0.0.1");
		Map<String, Object> z = post("/zones/one.test/add", "name", "ftp", "type", "A", "ttl", "300", "values", List.of("10.0.0.21"));
		List<String> before = records(z);
		long serial = serial(z);

		// off: the same records, all its own, and later changes of the defaults don't reach it
		z = post("/zones/one.test/defaults", "use", false);
		assertNull(z.get("inheritFrom"));
		assertEquals(serial + 1, serial(z));
		assertEquals(before.size(), records(z).size(), records(z).toString());
		assertFalse(records(z).toString().contains("*"), records(z).toString());
		assertFalse(TestFiles.read(zones.getChild("one.test.txt")).contains("$INHERIT"));
		assertTrue(zones.getChild("one.test.txt.previous").exists());
		assertFalse(zones.getChild("one.test.txt.jnl").exists());
		addDefault("mail", "10.0.0.25");
		assertFalse(records(get("/zones/one.test")).toString().contains("mail.one.test"));
		assertTrue(records(get("/zones/two.test")).contains("mail.two.test A 10.0.0.25 *"));

		// a record changed while off stays the domain's own when on again
		post("/zones/one.test/change", "name", "www", "type", "A", "data", "10.0.0.80", "newName", "www", "newType", "A",
				"ttl", "600", "newData", "10.9.9.9");
		serial = serial(get("/zones/one.test"));
		z = post("/zones/one.test/defaults", "use", true);
		assertEquals("shared", z.get("inheritFrom"));
		assertEquals(serial + 1, serial(z));
		assertTrue(records(z).contains("www.one.test A 10.9.9.9"), records(z).toString());
		assertTrue(records(z).contains("ftp.one.test A 10.0.0.21"), records(z).toString());
		assertTrue(records(z).contains("mail.one.test A 10.0.0.25 *"), records(z).toString());
		assertTrue(records(z).contains("one.test A 10.0.0.1 *"), "the same as the default again: " + records(z));

		// what a server reading the files again serves is the same
		List<String> served = records(z);
		server.loadZones();
		assertEquals(served, records(get("/zones/one.test")));
		assertEquals(serial + 1, serial(get("/zones/one.test")));

		assertThrows(IllegalArgumentException.class, () -> post("/zones/one.test/defaults", "use", "yes"));
		assertThrows(IllegalStateException.class, () -> post("/zones/nowhere.test/defaults", "use", false));
	}

	@ParameterizedTest
	@ValueSource(strings = { TestFiles.LOCAL })
	public void aDefaultRecordsFileThatWasThereIsNotReplaced(String fs) throws Exception {
		start(fs);
		addDefault("www", "10.0.0.80");
		server.stop();
		assertTrue(dir.getChild("shared.zone").delete());
		FileUserRegistry registry = new FileUserRegistry();
		registry.initialize(users);
		server = new DnsServer();
		server.setUserRegistry(registry);
		server.loadZones();
		assertFalse(dir.getChild("shared.zone").exists(), "the previous version is there: don't write a blank one over it");
	}
}
