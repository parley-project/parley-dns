package us.bringardner.parley.dns.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import us.bringardner.parley.dns.TestFiles;
import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.json.PlainJson;
import us.bringardner.parley.logging.testing.ErrorsExpected;
import us.bringardner.parley.net.server.WebInterface;

/** The DNS server's web page requests, on the local and the memory file system. */
@ErrorsExpected
public class TestDnsWebInterface {

	@TempDir
	Path tmp;

	private final Map<String, String> saved = new LinkedHashMap<>();
	private FileSource dir;
	private DnsServer server;
	private WebInterface web;

	private void start(String fileSystem) throws Exception {
		dir = TestFiles.folder(fileSystem, tmp);
		dir = TestFiles.newFolder(dir, "dnsweb");
		TestFiles.write(dir.getChild("primary.test.txt"), TestInheritedZones.primary(10, ""));
		TestFiles.write(dir.getChild("child.test.txt"), TestInheritedZones.child(5, ""));
		TestFiles.write(dir.getChild("shared.zone"), TestInheritedZones.primary(10, ""));
		set(DnsServer.PROP_ZONE_DIR, TestFiles.setting(dir));
		set(DnsServer.PROP_SHARED_ZONE, TestFiles.setting(dir.getChild("shared.zone")));
		set(DnsServer.PROP_DEFAULT_ZONE, "primary.test");
		server = new DnsServer();
		server.loadZones();
		web = server.getWebInterface();
	}

	private void set(String key, String value) {
		saved.put(key, System.getProperty(key));
		System.setProperty(key, value);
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

	/** name type data, with " *" for an inherited record */
	@SuppressWarnings("unchecked")
	private static List<String> records(Map<String, Object> zone) {
		List<String> ret = new ArrayList<>();
		for (Map<String, Object> r : (List<Map<String, Object>>) zone.get("records")) {
			ret.add(r.get("name") + " " + r.get("type") + " " + r.get("data") + (Boolean.TRUE.equals(r.get("inherited")) ? " *" : ""));
		}
		return ret;
	}

	private static long number(Map<String, Object> m, String key) {
		return ((Number) m.get(key)).longValue();
	}

	@ParameterizedTest
	@ValueSource(strings = { TestFiles.LOCAL, TestFiles.MEMORY })
	public void recordsAreChangedAsAnUpdateChangesThem(String fs) throws Exception {
		start(fs);
		String original = TestFiles.read(dir.getChild("child.test.txt"));
		Map<String, Object> z = post("/zones/child.test/add", "name", "ftp", "type", "A", "ttl", "600",
				"values", List.of("10.0.0.21", "10.0.0.22"));
		assertTrue(records(z).contains("ftp.child.test A 10.0.0.21") && records(z).contains("ftp.child.test A 10.0.0.22"), records(z).toString());
		assertEquals(6, number(z, "ownSerial"));
		// journaled, the zone file not rewritten
		assertEquals(original, TestFiles.read(dir.getChild("child.test.txt")));
		String journal = TestFiles.read(dir.getChild("child.test.txt.jnl"));
		assertTrue(journal.contains("web page user alice"), journal);

		z = post("/zones/child.test/change", "name", "ftp.child.test", "type", "A", "data", "10.0.0.22",
				"newName", "files", "newType", "CNAME", "ttl", "900", "newData", "www.child.test.");
		assertTrue(records(z).contains("files.child.test CNAME www.child.test."), records(z).toString());
		assertFalse(records(z).contains("ftp.child.test A 10.0.0.22"), records(z).toString());

		z = post("/zones/child.test/delete", "name", "ftp.child.test", "type", "A", "data", "10.0.0.21");
		assertFalse(records(z).toString().contains("ftp.child.test"), records(z).toString());

		// the SOA: a serial that isn't higher is raised
		long own = number(z, "ownSerial");
		z = post("/zones/child.test/change", "name", "child.test", "type", "SOA", "data", "", "newName", "@", "newType", "SOA",
				"ttl", "300", "newData", "ns1.primary.test. hostmaster 1 3600 1800 1209600 600");
		assertEquals(own + 1, number(z, "ownSerial"));

		// what a server reading the files again serves is the same
		List<String> before = records(z);
		server.loadZones();
		assertEquals(before, records(get("/zones/child.test")));

		assertThrows(IllegalArgumentException.class, () -> post("/zones/child.test/add", "name", "x", "type", "A", "ttl", "300",
				"values", List.of("not an address")));
		assertThrows(IllegalArgumentException.class, () -> post("/zones/child.test/add", "name", "x.other.test.", "type", "A",
				"ttl", "300", "values", List.of("10.0.0.1")));
		assertThrows(IllegalArgumentException.class, () -> post("/zones/child.test/add", "name", "x", "type", "A", "ttl", "soon",
				"values", List.of("10.0.0.1")));
		assertThrows(IllegalStateException.class, () -> post("/zones/child.test/delete", "name", "mx1", "type", "A", "data", "10.0.0.25"),
				"an inherited record");
		assertThrows(IllegalStateException.class, () -> post("/zones/nowhere.test/delete", "name", "x", "type", "A", "data", "1.2.3.4"));
	}

	@ParameterizedTest
	@ValueSource(strings = { TestFiles.LOCAL, TestFiles.MEMORY })
	public void theSharedZoneAndANewZone(String fs) throws Exception {
		start(fs);
		Map<String, Object> m = post("/shared/add", "name", "FTP", "type", "a", "ttl", "600", "values", List.of("10.0.0.21"));
		assertTrue(records(m).contains("ftp A 10.0.0.21"), records(m).toString());
		assertTrue(records(m).get(0).contains(" postmaster 11 "), records(m).get(0));
		assertTrue(dir.getChild("shared.zone.previous").exists());
		// served at once by the zone that inherits
		assertTrue(records(get("/zones/child.test")).contains("ftp.child.test A 10.0.0.21 *"));

		m = post("/shared/change", "name", "ftp", "type", "A", "data", "10.0.0.21", "newName", "files", "newType", "CNAME",
				"ttl", "900", "newData", "www");
		assertTrue(records(m).contains("files CNAME www"), records(m).toString());
		m = post("/shared/delete", "name", "files", "type", "CNAME", "data", "www");
		assertFalse(records(m).toString().contains("files"), records(m).toString());

		String before = TestFiles.read(dir.getChild("shared.zone"));
		assertThrows(IllegalArgumentException.class, () -> post("/shared/add", "name", "x", "type", "MX", "ttl", "300", "values", List.of("ten mail")));
		assertThrows(IllegalArgumentException.class, () -> post("/shared/add", "name", "x.example.", "type", "A", "ttl", "300", "values", List.of("10.0.0.1")));
		assertThrows(IllegalStateException.class, () -> post("/shared/delete", "name", "nothere", "type", "A", "data", "10.0.0.1"));
		assertEquals(before, TestFiles.read(dir.getChild("shared.zone")));

		assertEquals(Boolean.FALSE, get("/zones/new.test").get("exists"));
		Map<String, Object> z = post("/zones/New.Test.");
		assertEquals(Boolean.TRUE, z.get("exists"));
		assertTrue(records(z).contains("mx1.new.test A 10.0.0.25 *"), records(z).toString());
		assertTrue(TestFiles.read(dir.getChild("new.test.txt")).contains("$INHERIT"));
		assertThrows(IllegalArgumentException.class, () -> post("/zones/new.test"), "there already");
		TestFiles.write(dir.getChild("old.test.txt.jnl"), "base 1\n");
		assertThrows(IllegalArgumentException.class, () -> post("/zones/old.test"), "an old journal");
		assertFalse(dir.getChild("old.test.txt").exists());
		assertThrows(IllegalArgumentException.class, () -> post("/zones/bad_name.test"));
	}

	@ParameterizedTest
	@ValueSource(strings = { TestFiles.LOCAL })
	public void statusPageFilesAndRequestsThereAreNot(String fs) throws Exception {
		start(fs);
		Map<String, Object> s = get("/status");
		assertEquals("STOPPED", s.get("state"));
		assertEquals(2, ((List<?>) s.get("zones")).size());
		assertNull(get("/zones/child.test").get("readOnly"));
		assertNotNull(web.resource(WebInterface.SCRIPT));
		assertNotNull(web.resource(WebInterface.STYLES));
		assertNull(web.resource("../DnsServer.class"));
		assertThrows(IllegalArgumentException.class, () -> get("/nothing"));
		assertThrows(IllegalArgumentException.class, () -> web.call("DELETE", "/status", null, "alice"));
	}
}
