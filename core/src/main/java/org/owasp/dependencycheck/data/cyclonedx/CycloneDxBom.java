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
package org.owasp.dependencycheck.data.cyclonedx;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import javax.annotation.concurrent.NotThreadSafe;
import java.util.List;

/**
 * Represents a CycloneDX JSON SBOM.
 *
 * @author Dan Frederick
 */
@NotThreadSafe
@JsonIgnoreProperties(ignoreUnknown = true)
public class CycloneDxBom {

    /**
     * The BOM format; always {@code CycloneDX} for a CycloneDX SBOM.
     */
    private String bomFormat;

    /**
     * The CycloneDX specification version (e.g. {@code 1.5}).
     */
    private String specVersion;

    /**
     * The metadata of the SBOM.
     */
    private CycloneDxMetadata metadata;

    /**
     * The components described by the SBOM.
     */
    private List<CycloneDxComponent> components;

    /**
     * The dependency graph of the SBOM.
     */
    private List<CycloneDxDependencyNode> dependencies;

    /**
     * Returns the BOM format.
     *
     * @return the BOM format
     */
    public String getBomFormat() {
        return bomFormat;
    }

    /**
     * Returns the CycloneDX specification version.
     *
     * @return the CycloneDX specification version
     */
    public String getSpecVersion() {
        return specVersion;
    }

    /**
     * Returns the metadata of the SBOM.
     *
     * @return the metadata of the SBOM
     */
    public CycloneDxMetadata getMetadata() {
        return metadata;
    }

    /**
     * Returns the components described by the SBOM.
     *
     * @return the components described by the SBOM
     */
    public List<CycloneDxComponent> getComponents() {
        return components;
    }

    /**
     * Returns the dependency graph of the SBOM.
     *
     * @return the dependency graph of the SBOM
     */
    public List<CycloneDxDependencyNode> getDependencies() {
        return dependencies;
    }
}
