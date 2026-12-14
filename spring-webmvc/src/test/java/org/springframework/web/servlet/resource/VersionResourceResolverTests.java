/*
 * Copyright 2002-2017 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.springframework.web.servlet.resource;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.hamcrest.Matcher;
import org.hamcrest.Matchers;
import org.junit.Before;
import org.junit.Test;

import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.mock.web.test.MockHttpServletRequest;
import org.springframework.util.DigestUtils;
import org.springframework.util.FileCopyUtils;

import static org.hamcrest.Matchers.*;
import static org.junit.Assert.*;
import static org.mockito.BDDMockito.*;

/**
 * Unit tests for {@link VersionResourceResolver}
 *
 * @author Brian Clozel
 * @author Sam Brannen
 */
public class VersionResourceResolverTests {

	private List<Resource> locations;

	private VersionResourceResolver resolver;

	private ResourceResolverChain chain;

	private VersionStrategy versionStrategy;


	@Before
	public void setup() {
		this.locations = new ArrayList<>();
		this.locations.add(new ClassPathResource("test/", getClass()));
		this.locations.add(new ClassPathResource("testalternatepath/", getClass()));

		this.resolver = new VersionResourceResolver();
		this.chain = mock(ResourceResolverChain.class);
		this.versionStrategy = mock(VersionStrategy.class);
	}

	@Test
	public void resolveResourceExisting() throws Exception {
		String file = "bar.css";
		Resource expected = new ClassPathResource("test/" + file, getClass());
		given(this.chain.resolveResource(null, file, this.locations)).willReturn(expected);

		this.resolver.setStrategyMap(Collections.singletonMap("/**", this.versionStrategy));
		Resource actual = this.resolver.resolveResourceInternal(null, file, this.locations, this.chain);
		assertEquals(expected, actual);
		verify(this.chain, times(1)).resolveResource(null, file, this.locations);
		verify(this.versionStrategy, never()).extractVersion(file);
	}

	@Test
	public void resolveResourceNoVersionStrategy() throws Exception {
		String file = "missing.css";
		given(this.chain.resolveResource(null, file, this.locations)).willReturn(null);

		this.resolver.setStrategyMap(Collections.emptyMap());
		Resource actual = this.resolver.resolveResourceInternal(null, file, this.locations, this.chain);
		assertNull(actual);
		verify(this.chain, times(1)).resolveResource(null, file, this.locations);
	}

	@Test
	public void resolveResourceNoVersionInPath() throws Exception {
		String file = "bar.css";
		given(this.chain.resolveResource(null, file, this.locations)).willReturn(null);
		given(this.versionStrategy.extractVersion(file)).willReturn("");

		this.resolver.setStrategyMap(Collections.singletonMap("/**", this.versionStrategy));
		Resource actual = this.resolver.resolveResourceInternal(null, file, this.locations, this.chain);
		assertNull(actual);
		verify(this.chain, times(1)).resolveResource(null, file, this.locations);
		verify(this.versionStrategy, times(1)).extractVersion(file);
	}

	@Test
	public void resolveResourceNoResourceAfterVersionRemoved() throws Exception {
		String versionFile = "bar-version.css";
		String version = "version";
		String file = "bar.css";
		given(this.chain.resolveResource(null, versionFile, this.locations)).willReturn(null);
		given(this.chain.resolveResource(null, file, this.locations)).willReturn(null);
		given(this.versionStrategy.extractVersion(versionFile)).willReturn(version);
		given(this.versionStrategy.removeVersion(versionFile, version)).willReturn(file);

		this.resolver.setStrategyMap(Collections.singletonMap("/**", this.versionStrategy));
		Resource actual = this.resolver.resolveResourceInternal(null, versionFile, this.locations, this.chain);
		assertNull(actual);
		verify(this.versionStrategy, times(1)).removeVersion(versionFile, version);
	}

	@Test
	public void resolveResourceVersionDoesNotMatch() throws Exception {
		String versionFile = "bar-version.css";
		String version = "version";
		String file = "bar.css";
		Resource expected = new ClassPathResource("test/" + file, getClass());
		given(this.chain.resolveResource(null, versionFile, this.locations)).willReturn(null);
		given(this.chain.resolveResource(null, file, this.locations)).willReturn(expected);
		given(this.versionStrategy.extractVersion(versionFile)).willReturn(version);
		given(this.versionStrategy.removeVersion(versionFile, version)).willReturn(file);
		given(this.versionStrategy.getResourceVersion(expected)).willReturn("newer-version");

		this.resolver.setStrategyMap(Collections.singletonMap("/**", this.versionStrategy));
		Resource actual = this.resolver.resolveResourceInternal(null, versionFile, this.locations, this.chain);
		assertNull(actual);
		verify(this.versionStrategy, times(1)).getResourceVersion(expected);
	}

	@Test
	public void resolveResourceSuccess() throws Exception {
		String versionFile = "bar-version.css";
		String version = "version";
		String file = "bar.css";
		Resource expected = new ClassPathResource("test/" + file, getClass());
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/resources/bar-version.css");
		given(this.chain.resolveResource(request, versionFile, this.locations)).willReturn(null);
		given(this.chain.resolveResource(request, file, this.locations)).willReturn(expected);
		given(this.versionStrategy.extractVersion(versionFile)).willReturn(version);
		given(this.versionStrategy.removeVersion(versionFile, version)).willReturn(file);
		given(this.versionStrategy.getResourceVersion(expected)).willReturn(version);

		this.resolver
				.setStrategyMap(Collections.singletonMap("/**", this.versionStrategy));
		Resource actual = this.resolver.resolveResourceInternal(request, versionFile, this.locations, this.chain);
		assertEquals(expected.getFilename(), actual.getFilename());
		verify(this.versionStrategy, times(1)).getResourceVersion(expected);
		assertThat(actual, instanceOf(HttpResource.class));
		assertEquals("\"" + version + "\"", ((HttpResource)actual).getResponseHeaders().getETag());
	}

	@Test  // CVE-2026-41843
	public void resolveResourceWithTraversalSynthesizedByVersionRemoval() throws Exception {
		// "-sha" occurs twice; deleting *every* occurrence turns this into "../testsecret/secret"
		String versionFile = ".-sha.-sha/testsecret/secret";
		String traversalPath = "../testsecret/secret";
		ContentVersionStrategy strategy = new ContentVersionStrategy();

		// The exploit itself: the version is extracted, and removing it must not synthesize "../"
		assertEquals("sha", strategy.extractVersion(versionFile));
		assertFalse(strategy.removeVersion(versionFile, "sha").contains("../"));

		given(this.chain.resolveResource(any(), any(), any())).willReturn(null);

		this.resolver.setStrategyMap(Collections.singletonMap("/**", strategy));
		Resource actual = this.resolver.resolveResourceInternal(null, versionFile, this.locations, this.chain);

		assertNull(actual);
		// The traversal path must never reach the rest of the chain
		verify(this.chain, never()).resolveResource(null, traversalPath, this.locations);
	}

	@Test  // CVE-2026-41842, CVE-2026-41843
	public void resolveProtectedResourceSynthesizedByVersionRemoval() throws Exception {
		// "META-I-{hash}NF/..." holds no "META-INF" of its own, so it clears the resource
		// handler's checks, but removing *every* occurrence of the version turns it into
		// "META-INF/resources/webjars/foo/2.3/foo.txt", whose content hash is the version.
		Resource location = new ClassPathResource("org/springframework/web/servlet/resource/");
		testResolveProtectedResourceSynthesizedByVersionRemoval(
				location, "META-I", "NF/resources/webjars/foo/2.3/foo", ".txt");
	}

	@Test  // CVE-2026-41843
	public void resolveProtectedResourceInDifferentCaseSynthesizedByVersionRemoval() throws Exception {
		// Same as above, for "web-inf/secret.txt": on case-insensitive file systems
		// this reaches the same files as "WEB-INF/secret.txt"
		Resource location = new ClassPathResource("test/", getClass());
		testResolveProtectedResourceSynthesizedByVersionRemoval(location, "web-i", "nf/secret", ".txt");
	}

	private void testResolveProtectedResourceSynthesizedByVersionRemoval(
			Resource location, String before, String after, String extension) throws Exception {

		String protectedPath = before + after + extension;
		Resource protectedResource = location.createRelative(protectedPath);
		assertTrue(protectedPath + " doesn't actually exist as a relative path", protectedResource.exists());
		String hash = DigestUtils.md5DigestAsHex(FileCopyUtils.copyToByteArray(protectedResource.getInputStream()));
		String requestPath = before + "-" + hash + after + "-" + hash + extension;

		VersionResourceResolver versionResolver = new VersionResourceResolver();
		versionResolver.addContentVersionStrategy("/**");
		ResourceResolverChain chain = new DefaultResourceResolverChain(
				Arrays.asList(versionResolver, new PathResourceResolver()));
		List<Resource> locations = Collections.singletonList(location);

		// Sanity check: the protected resource is reachable when asked for directly
		assertNotNull(chain.resolveResource(null, protectedPath, locations));

		assertNull(requestPath, chain.resolveResource(null, requestPath, locations));
	}

	@Test  // CVE-2026-41843
	public void resolveResourceIgnoresTraversalPathAfterVersionRemoved() throws Exception {
		testResolveResourceIgnoresPathAfterVersionRemoved("../testsecret/secret.txt");
		testResolveResourceIgnoresPathAfterVersionRemoved("/../testsecret/secret.txt");
		testResolveResourceIgnoresPathAfterVersionRemoved("test/../../testsecret/secret.txt");
		testResolveResourceIgnoresPathAfterVersionRemoved("test//../../testsecret/secret.txt");
		testResolveResourceIgnoresPathAfterVersionRemoved("..\\testsecret\\secret.txt");
	}

	@Test  // CVE-2026-41843
	public void resolveResourceIgnoresProtectedDirectoryAfterVersionRemoved() throws Exception {
		// both the canonical and the lower/mixed case forms must be rejected
		testResolveResourceIgnoresPathAfterVersionRemoved("WEB-INF/web.xml");
		testResolveResourceIgnoresPathAfterVersionRemoved("web-inf/web.xml");
		testResolveResourceIgnoresPathAfterVersionRemoved("Web-Inf/web.xml");
		testResolveResourceIgnoresPathAfterVersionRemoved("META-INF/MANIFEST.MF");
		testResolveResourceIgnoresPathAfterVersionRemoved("meta-inf/MANIFEST.MF");
		testResolveResourceIgnoresPathAfterVersionRemoved("Meta-Inf/MANIFEST.MF");
	}

	@Test  // CVE-2026-41843
	public void resolveResourceIgnoresEncodedInvalidPathAfterVersionRemoved() throws Exception {
		testResolveResourceIgnoresPathAfterVersionRemoved("%2e%2e/testsecret/secret.txt");
		testResolveResourceIgnoresPathAfterVersionRemoved("%2E%2E%5Ctestsecret/secret.txt");
		testResolveResourceIgnoresPathAfterVersionRemoved("%77eb-inf/web.xml");
		testResolveResourceIgnoresPathAfterVersionRemoved("%6Deta-inf/MANIFEST.MF");
		testResolveResourceIgnoresPathAfterVersionRemoved("%2F%2Ffile:/etc/passwd");
	}

	@Test  // CVE-2026-41843
	public void resolveResourceIgnoresUrlPathAfterVersionRemoved() throws Exception {
		testResolveResourceIgnoresPathAfterVersionRemoved("file:/etc/passwd");
		testResolveResourceIgnoresPathAfterVersionRemoved("/file:/etc/passwd");
		testResolveResourceIgnoresPathAfterVersionRemoved("url:/etc/passwd");
	}

	@Test  // CVE-2026-41842
	public void resolveResourceIgnoresBlankPathAfterVersionRemoved() throws Exception {
		testResolveResourceIgnoresPathAfterVersionRemoved("");
		testResolveResourceIgnoresPathAfterVersionRemoved(" ");
	}

	private void testResolveResourceIgnoresPathAfterVersionRemoved(String simplePath) throws Exception {
		String versionFile = "bar-version.css";
		String version = "version";
		Resource resource = new ClassPathResource("test/bar.css", getClass());
		ResourceResolverChain chain = mock(ResourceResolverChain.class);
		VersionStrategy versionStrategy = mock(VersionStrategy.class);
		given(chain.resolveResource(null, versionFile, this.locations)).willReturn(null);
		given(chain.resolveResource(null, simplePath, this.locations)).willReturn(resource);
		given(versionStrategy.extractVersion(versionFile)).willReturn(version);
		given(versionStrategy.removeVersion(versionFile, version)).willReturn(simplePath);
		given(versionStrategy.getResourceVersion(resource)).willReturn(version);

		this.resolver.setStrategyMap(Collections.singletonMap("/**", versionStrategy));
		Resource actual = this.resolver.resolveResourceInternal(null, versionFile, this.locations, chain);

		assertNull(simplePath, actual);
		// The invalid path must never reach the rest of the chain
		verify(chain, never()).resolveResource(null, simplePath, this.locations);
	}

	@Test
	public void getStrategyForPath() throws Exception {
		Map<String, VersionStrategy> strategies = new HashMap<>();
		VersionStrategy jsStrategy = mock(VersionStrategy.class);
		VersionStrategy catchAllStrategy = mock(VersionStrategy.class);
		strategies.put("/**", catchAllStrategy);
		strategies.put("/**/*.js", jsStrategy);
		this.resolver.setStrategyMap(strategies);

		assertEquals(catchAllStrategy, this.resolver.getStrategyForPath("foo.css"));
		assertEquals(catchAllStrategy, this.resolver.getStrategyForPath("foo-js.css"));
		assertEquals(jsStrategy, this.resolver.getStrategyForPath("foo.js"));
		assertEquals(jsStrategy, this.resolver.getStrategyForPath("bar/foo.js"));
	}

	// SPR-13883
	@Test
	public void shouldConfigureFixedPrefixAutomatically() throws Exception {

		this.resolver.addFixedVersionStrategy("fixedversion", "/js/**", "/css/**", "/fixedversion/css/**");

		Matcher<VersionStrategy> matcher = Matchers.instanceOf(FixedVersionStrategy.class);
		assertThat(this.resolver.getStrategyMap().size(), is(4));
		assertThat(this.resolver.getStrategyForPath("js/something.js"), matcher);
		assertThat(this.resolver.getStrategyForPath("fixedversion/js/something.js"), matcher);
		assertThat(this.resolver.getStrategyForPath("css/something.css"), matcher);
		assertThat(this.resolver.getStrategyForPath("fixedversion/css/something.css"), matcher);
	}

	@Test // SPR-15372
	public void resolveUrlPathNoVersionStrategy() throws Exception {
		given(this.chain.resolveUrlPath("/foo.css", this.locations)).willReturn("/foo.css");
		String resolved = this.resolver.resolveUrlPathInternal("/foo.css", this.locations, this.chain);
		assertThat(resolved, is("/foo.css"));
	}


}
