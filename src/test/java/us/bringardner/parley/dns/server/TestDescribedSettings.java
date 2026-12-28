package us.bringardner.parley.dns.server;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.core.BaseObject;
import us.bringardner.parley.core.setting.SettingDescriptor;
import us.bringardner.parley.dns.resolve.Resolver;
import us.bringardner.parley.dns.resolve.ResolverThread;

/** Every setting of a DNS server has a descriptor. No server is started. */
public class TestDescribedSettings {

	/** Not settings of a server: the file's own name, two that are no longer used, and the process's */
	private static final Set<String> NOT_DESCRIBED = Set.of(DnsServer.PROP_DNS_PROPERTIES, DnsServer.PROP_DEFAULT_ZONE,
			DnsServer.PROP_TCP_TIMEOUT, DnsServer.PROP_EXIT_ON_FATAL_ERROR);

	@AfterEach
	public void clear() {
		System.clearProperty(DnsServer.PROP_DNS_PROPERTIES);
		BaseObject.clearSettings();
	}

	@Test
	public void everySettingHasADescriptor() throws Exception {
		Set<String> described = new TreeSet<>();
		for (SettingDescriptor d : new DnsServer().getSettingDescriptors()) {
			described.add("parley.dns." + d.getKey());
		}
		Set<String> missing = new TreeSet<>();
		for (Class<?> c : List.of(DnsServer.class, Resolver.class, ResolverThread.class, UDPProsessor.class)) {
			for (Field f : c.getDeclaredFields()) {
				if (Modifier.isStatic(f.getModifiers()) && f.getName().startsWith("PROP_")) {
					f.setAccessible(true);
					String name = (String) f.get(null);
					if (!described.contains(name) && !NOT_DESCRIBED.contains(name)) {
						missing.add(name);
					}
				}
			}
		}
		assertEquals(Set.of(), missing);
	}

	@Test
	public void aResolverSettingInTheFileIsLoaded(@TempDir Path dir) throws Exception {
		Path file = dir.resolve("dns.properties");
		Files.writeString(file, Resolver.PROP_RESOLVER_COUNT + "=3\n");
		System.setProperty(DnsServer.PROP_DNS_PROPERTIES, file.toString().replace('\\', '/'));
		DnsServer server = new DnsServer();
		server.loadSettings();
		for (SettingDescriptor d : server.getSettingDescriptors()) {
			if (d.getKey().equals("resolvers")) {
				assertEquals("3", d.currentValue());
				return;
			}
		}
		throw new AssertionError("no resolvers descriptor");
	}
}
