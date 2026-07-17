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
 * Represents a single entry in the {@code dependencies} array of a CycloneDX
 * SBOM - the BOM's dependency graph.
 *
 * @author Dan Frederick
 */
@NotThreadSafe
@JsonIgnoreProperties(ignoreUnknown = true)
public class CycloneDxDependencyNode {

    /**
     * The BOM reference of the component this graph entry describes.
     */
    private String ref;

    /**
     * The BOM references of the components that {@link #ref} directly depends
     * on.
     */
    private List<String> dependsOn;

    /**
     * Returns the BOM reference of the component this graph entry describes.
     *
     * @return the BOM reference
     */
    public String getRef() {
        return ref;
    }

    /**
     * Returns the BOM references of the direct dependencies.
     *
     * @return the BOM references of the direct dependencies
     */
    public List<String> getDependsOn() {
        return dependsOn;
    }
}
