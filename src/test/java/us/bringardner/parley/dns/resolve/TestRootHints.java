package us.bringardner.parley.dns.resolve;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.TreeMap;

import org.junit.jupiter.api.Test;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.memory.MemoryFileSourceFactory;

/** The root servers the resolver starts from: IANA's list in the jar, replaced by a root.hints in the DNS directory. */
public class TestRootHints {

	private static TreeMap<String,String> addresses(List<RemoteServer> list) {
		TreeMap<String,String> ret = new TreeMap<>();
		for(RemoteServer s : list) {
			assertEquals(1, s.getAddressCount());
			ServerA a = s.iterator().next();
			ret.put(a.getName(), a.getAddress().getHostAddress());
		}
		return ret;
	}

	@Test
	public void theJarHasTheThirteenRootServers() throws Exception {
		TreeMap<String,String> roots = addresses(Resolver.builtInRootServers());
		assertEquals(13, roots.size());
		assertEquals("198.41.0.4", roots.get("a.root-servers.net"));
		assertEquals("202.12.27.33", roots.get("m.root-servers.net"));
		for(char c = 'a'; c <= 'm'; c++) {
			assertTrue(roots.containsKey(c + ".root-servers.net"), "" + c);
		}
	}

	@Test
	public void aFileOfHintsIsReadByItsIpv4Address() throws Exception {
		String text = "# a comment\nns1.example=192.0.2.1,2001:db8::1,Example\nns2.example=192.0.2.2\n";
		TreeMap<String,String> roots = addresses(Resolver.parseRootHints(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8))));
		assertEquals("{ns1.example=192.0.2.1, ns2.example=192.0.2.2}", roots.toString());
	}

	@Test
	public void startingWithoutAFileUsesTheJarsList() throws Exception {
		Resolver.setRootServersForTests(new ArrayList<>());
		MemoryFileSourceFactory mem = new MemoryFileSourceFactory();
		Properties p = new Properties();
		p.setProperty("parley.dns.dnsDir", "/no-such-dns-dir");
		p.setProperty("parley.dns.resolvers", "1");
		try {
			Resolver.initResolver(p, mem);
			assertEquals(13, Resolver.rootServers().size());
		} finally {
			Resolver.shutDown();
			Resolver.awaitShutdown(5000);
			Resolver.setRootServersForTests(new ArrayList<>());
		}
	}

	@Test
	public void aFileInTheDnsDirectoryReplacesTheJarsList() throws Exception {
		Resolver.setRootServersForTests(new ArrayList<>());
		MemoryFileSourceFactory mem = new MemoryFileSourceFactory();
		FileSource dir = mem.createFileSource("/dns");
		dir.mkdirs();
		try (java.io.OutputStream o = dir.getChild(Resolver.ROOT_HINTS_FILE).getOutputStream()) {
			o.write("my.root=192.0.2.53\n".getBytes(StandardCharsets.UTF_8));
		}
		Properties p = new Properties();
		p.setProperty("parley.dns.dnsDir", "/dns");
		p.setProperty("parley.dns.resolvers", "1");
		try {
			Resolver.initResolver(p, mem);
			assertEquals("{my.root=192.0.2.53}", addresses(Resolver.rootServers()).toString());
		} finally {
			Resolver.shutDown();
			Resolver.awaitShutdown(5000);
			Resolver.setRootServersForTests(new ArrayList<>());
		}
	}

	@Test
	public void aFileWithNoServersMeansNoRootServers() throws Exception {
		Resolver.setRootServersForTests(new ArrayList<>());
		MemoryFileSourceFactory mem = new MemoryFileSourceFactory();
		FileSource dir = mem.createFileSource("/dns-none");
		dir.mkdirs();
		try (java.io.OutputStream o = dir.getChild(Resolver.ROOT_HINTS_FILE).getOutputStream()) {
			o.write("# no root servers: this resolver only knows what it serves\n".getBytes(StandardCharsets.UTF_8));
		}
		Properties p = new Properties();
		p.setProperty("parley.dns.dnsDir", "/dns-none");
		p.setProperty("parley.dns.resolvers", "1");
		try {
			Resolver.initResolver(p, mem);
			assertEquals(0, Resolver.rootServers().size());
		} finally {
			Resolver.shutDown();
			Resolver.awaitShutdown(5000);
			Resolver.setRootServersForTests(new ArrayList<>());
		}
	}
}
