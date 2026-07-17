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

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;

import javax.annotation.concurrent.ThreadSafe;
import java.io.IOException;
import java.io.InputStream;

/**
 * Parses a CycloneDX JSON SBOM into a {@link CycloneDxBom}. The parser is a
 * plain deserializer; validating that the document is actually a CycloneDX BOM
 * (e.g. checking {@code bomFormat}) is left to the caller.
 *
 * @author Dan Frederick
 */
@ThreadSafe
public final class CycloneDxParser {

    /**
     * A reusable reader for {@link CycloneDxBom}.
     */
    private static final ObjectReader READER = new ObjectMapper()
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .readerFor(CycloneDxBom.class);

    /**
     * Parses the given input stream as a CycloneDX JSON SBOM.
     *
     * @param inputStream the stream to parse
     * @return the parsed BOM
     * @throws IOException thrown if the stream cannot be read or is not valid
     * JSON
     */
    public CycloneDxBom parse(InputStream inputStream) throws IOException {
        return READER.readValue(inputStream);
    }
}
