/*
 * This file is part of dependency-check-core.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Copyright (c) 2026 The OWASP Foundation. All Rights Reserved.
 */
package org.owasp.dependencycheck.analyzer;

import org.apache.commons.lang3.ArrayUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.dependencycheck.BaseDBTestCase;
import org.owasp.dependencycheck.BaseTest;
import org.owasp.dependencycheck.Engine;
import org.owasp.dependencycheck.data.nvd.ecosystem.Ecosystem;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.dependency.naming.GenericIdentifier;
import org.owasp.dependencycheck.dependency.naming.PurlIdentifier;
import org.owasp.dependencycheck.utils.Settings;

import java.io.File;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for CycloneDxAnalyzer.
 *
 * @author Dan Frederick
 */
class CycloneDxAnalyzerTest extends BaseDBTestCase {

    /**
     * The analyzer to test.
     */
    private CycloneDxAnalyzer analyzer;

    /**
     * Correctly setup the analyzer for testing.
     *
     * @throws Exception thrown if there is a problem
     */
    @BeforeEach
    @Override
    public void setUp() throws Exception {
        super.setUp();
        analyzer = new CycloneDxAnalyzer();
        analyzer.initialize(getSettings());
        analyzer.setFilesMatched(true);
        analyzer.prepare(null);
    }

    /**
     * Cleanup the analyzer's temp files, etc.
     *
     * @throws Exception thrown if there is a problem
     */
    @AfterEach
    @Override
    public void tearDown() throws Exception {
        analyzer.close();
        super.tearDown();
    }

    /**
     * Test of getName method, of class CycloneDxAnalyzer.
     */
    @Test
    void testGetName() {
        assertEquals("CycloneDX SBOM Analyzer", analyzer.getName());
    }

    /**
     * Test of the file filter of class CycloneDxAnalyzer.
     */
    @Test
    void testSupportsFiles() {
        assertTrue(analyzer.accept(new File("sbom.json")));
        assertTrue(analyzer.accept(new File("bom.json")));
        assertTrue(analyzer.accept(new File("app.cdx.json")));
        assertFalse(analyzer.accept(new File("package.json")));
        assertFalse(analyzer.accept(new File("maven_install.json")));
    }

    /**
     * Test of analyze method, of class CycloneDxAnalyzer.
     *
     * @throws Exception is thrown when an exception occurs.
     */
    @Test
    void testAnalyzeSbom() throws Exception {
        try (Engine engine = new Engine(getSettings())) {
            final Dependency result = new Dependency(BaseTest.getResourceAsFile(this,
                    "cyclonedx/sbom.json"));
            engine.addDependency(result);
            analyzer.analyze(result, engine);
            //make sure the redundant sbom.json is removed
            assertFalse(ArrayUtils.contains(engine.getDependencies(), result));
            assertEquals(4, engine.getDependencies().length);

            final Dependency lodash = findDependency(engine, "lodash");
            assertEquals("4.17.20", lodash.getVersion());
            assertEquals(Ecosystem.NODEJS, lodash.getEcosystem());
            assertEquals("lodash:4.17.20", lodash.getDisplayFileName());
            assertEquals("33ecb1d64e5d9a1b6ab6d579d2a2e6d9c60f2f35", lodash.getSha1sum());
            assertEquals("12c05d76e97e29506d92495aebeef261fa1cd256d4a19bd45b404b30d0071adc", lodash.getSha256sum());
            assertTrue(lodash.getSoftwareIdentifiers().stream().anyMatch(i -> i instanceof PurlIdentifier));

            final Dependency babel = findDependency(engine, "@babel/core");
            assertEquals("7.20.0", babel.getVersion());
            assertEquals(Ecosystem.NODEJS, babel.getEcosystem());
            assertEquals("@babel/core:7.20.0", babel.getDisplayFileName());

            final Dependency commonsText = findDependency(engine, "org.apache.commons:commons-text");
            assertEquals("1.9", commonsText.getVersion());
            assertEquals(Ecosystem.JAVA, commonsText.getEcosystem());
            assertTrue(commonsText.getSoftwareIdentifiers().stream().anyMatch(i -> i instanceof PurlIdentifier));

            final Dependency widget = findDependency(engine, "internal-widget");
            assertEquals("2.3.4", widget.getVersion());
            assertNull(widget.getEcosystem());
            assertTrue(widget.getSoftwareIdentifiers().stream().anyMatch(i -> i instanceof GenericIdentifier));
        }
    }

    /**
     * Test of analyze method with transitive dependencies excluded.
     *
     * @throws Exception is thrown when an exception occurs.
     */
    @Test
    void testExcludeTransitive() throws Exception {
        getSettings().setBoolean(Settings.KEYS.ANALYZER_CYCLONEDX_EXCLUDE_TRANSITIVE, true);
        try (Engine engine = new Engine(getSettings())) {
            final Dependency result = new Dependency(BaseTest.getResourceAsFile(this,
                    "cyclonedx/sbom.json"));
            engine.addDependency(result);
            analyzer.analyze(result, engine);
            assertFalse(ArrayUtils.contains(engine.getDependencies(), result));
            final List<String> names = Arrays.stream(engine.getDependencies())
                    .map(Dependency::getName)
                    .sorted()
                    .collect(Collectors.toList());
            assertEquals(Arrays.asList("lodash", "org.apache.commons:commons-text"), names);
        }
    }

    /**
     * Test that a non-CycloneDX sbom.json is left alone.
     *
     * @throws Exception is thrown when an exception occurs.
     */
    @Test
    void testAnalyzeNonCycloneDx() throws Exception {
        try (Engine engine = new Engine(getSettings())) {
            final Dependency result = new Dependency(BaseTest.getResourceAsFile(this,
                    "cyclonedx/not-cyclonedx/sbom.json"));
            engine.addDependency(result);
            analyzer.analyze(result, engine);
            //the original file dependency must remain and nothing may be added
            assertTrue(ArrayUtils.contains(engine.getDependencies(), result));
            assertEquals(1, engine.getDependencies().length);
        }
    }

    /**
     * Test that a malformed CycloneDX file does not fail the scan.
     *
     * @throws Exception is thrown when an exception occurs.
     */
    @Test
    void testAnalyzeMalformed() throws Exception {
        try (Engine engine = new Engine(getSettings())) {
            final Dependency result = new Dependency(BaseTest.getResourceAsFile(this,
                    "cyclonedx/malformed.cdx.json"));
            engine.addDependency(result);
            analyzer.analyze(result, engine);
            assertTrue(ArrayUtils.contains(engine.getDependencies(), result));
            assertEquals(1, engine.getDependencies().length);
        }
    }

    /**
     * Finds a dependency by name, asserting it exists.
     *
     * @param engine the engine holding the dependencies
     * @param name the dependency name to find
     * @return the dependency
     */
    private Dependency findDependency(Engine engine, String name) {
        final Dependency found = Arrays.stream(engine.getDependencies())
                .filter(d -> name.equals(d.getName()))
                .findFirst()
                .orElse(null);
        assertNotNull(found, "Expected to find " + name);
        return found;
    }
}
