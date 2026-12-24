package us.bringardner.parley.dns.server;

import java.io.IOException;
import java.util.Collections;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;

import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.net.server.DomainListUnavailableException;
import us.bringardner.parley.net.server.IDomainList;

/**
 * The domains of the server's user registry ({@link UserRegistry#findDomains()}), so a domain added to the
 * system once is served by DNS too. A name without a dot (localhost) is left out: it isn't a zone to serve.
 */
class RegistryDomainList implements IDomainList {

	private final UserRegistry registry;
	private volatile Set<String> domains = Collections.emptySet();

	RegistryDomainList(UserRegistry registry) throws DomainListUnavailableException {
		this.registry = registry;
		reload();
	}

	UserRegistry getRegistry() {
		return registry;
	}

	@Override
	public void initialize(Function<String, String> setting) throws IOException {
		//  the registry has its own settings
	}

	@Override
	public boolean contains(String domain) {
		return domain != null && domains.contains(normalize(domain));
	}

	@Override
	public Set<String> getDomains() {
		return domains;
	}

	@Override
	public void reload() throws DomainListUnavailableException {
		read();
	}

	@Override
	public boolean reloadIfChanged() throws DomainListUnavailableException {
		return read();
	}

	private synchronized boolean read() throws DomainListUnavailableException {
		Set<String> ret = new TreeSet<String>();
		try {
			//  a registry kept in a file reads it again if it changed
			registry.refresh();
			for(ParleyPrincipal p : registry.findDomains()) {
				String n = normalize(p.getName());
				if( n.indexOf('.') > 0 ) {
					ret.add(n);
				}
			}
		} catch(UserRegistryUnavailableException e) {
			throw new DomainListUnavailableException("Can't read the domains of the user registry: "+e.getMessage(), e);
		}
		boolean changed = !ret.equals(domains);
		domains = Collections.unmodifiableSet(ret);
		return changed;
	}

	private static String normalize(String name) {
		String n = name.trim().toLowerCase(Locale.ROOT);
		return n.endsWith(".") ? n.substring(0, n.length()-1) : n;
	}

	@Override
	public String toString() {
		return "the user registry";
	}
}
