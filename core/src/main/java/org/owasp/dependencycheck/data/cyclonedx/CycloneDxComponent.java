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
import com.fasterxml.jackson.annotation.JsonProperty;

import javax.annotation.concurrent.NotThreadSafe;
import java.util.List;

/**
 * Represents a single entry in the {@code components} array of a CycloneDX
 * SBOM.
 *
 * @author Dan Frederick
 */
@NotThreadSafe
@JsonIgnoreProperties(ignoreUnknown = true)
public class CycloneDxComponent {

    /**
     * The BOM reference used to link the component into the BOM's dependency
     * graph.
     */
    @JsonProperty("bom-ref")
    private String bomRef;

    /**
     * The component type (e.g. {@code library}, {@code application}).
     */
    private String type;

    /**
     * The grouping name, namespace, or vendor of the component.
     */
    private String group;

    /**
     * The name of the component.
     */
    private String name;

    /**
     * The version of the component.
     */
    private String version;

    /**
     * The package-url (purl) of the component.
     */
    private String purl;

    /**
     * The description of the component.
     */
    private String description;

    /**
     * The hashes of the component.
     */
    private List<CycloneDxHash> hashes;

    /**
     * Returns the BOM reference.
     *
     * @return the BOM reference
     */
    public String getBomRef() {
        return bomRef;
    }

    /**
     * Returns the component type.
     *
     * @return the component type
     */
    public String getType() {
        return type;
    }

    /**
     * Returns the group of the component.
     *
     * @return the group of the component
     */
    public String getGroup() {
        return group;
    }

    /**
     * Returns the name of the component.
     *
     * @return the name of the component
     */
    public String getName() {
        return name;
    }

    /**
     * Returns the version of the component.
     *
     * @return the version of the component
     */
    public String getVersion() {
        return version;
    }

    /**
     * Returns the package-url (purl) of the component.
     *
     * @return the package-url of the component
     */
    public String getPurl() {
        return purl;
    }

    /**
     * Returns the description of the component.
     *
     * @return the description of the component
     */
    public String getDescription() {
        return description;
    }

    /**
     * Returns the hashes of the component.
     *
     * @return the hashes of the component
     */
    public List<CycloneDxHash> getHashes() {
        return hashes;
    }
}
