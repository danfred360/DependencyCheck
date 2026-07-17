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

/**
 * Represents the {@code metadata} object of a CycloneDX SBOM.
 *
 * @author Dan Frederick
 */
@NotThreadSafe
@JsonIgnoreProperties(ignoreUnknown = true)
public class CycloneDxMetadata {

    /**
     * The root component the SBOM describes.
     */
    private CycloneDxComponent component;

    /**
     * Returns the root component the SBOM describes.
     *
     * @return the root component
     */
    public CycloneDxComponent getComponent() {
        return component;
    }
}
