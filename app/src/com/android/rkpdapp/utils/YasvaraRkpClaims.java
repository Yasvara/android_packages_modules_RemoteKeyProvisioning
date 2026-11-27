/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.rkpdapp.utils;

import android.os.SystemProperties;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Unverified boot-state claims for the CSR unverified device info map, appended while
 * the spoof is enabled. The canonical digest {@code ro.yasvara.boot.digest} is a real
 * per-boot measurement published by system_server; these claims only reference it and
 * never fabricate a fallback. Missing toggles or an unreadable digest leave the map
 * untouched, mirroring the keystore2 yasvara attestation patcher doctrine.
 */
public final class YasvaraRkpClaims {
    private static final String PROP_TRICKY = "persist.sys.yasvara.trickystore";
    private static final String PROP_SPOOF = "persist.sys.yasvara.rkp_spoof";
    private static final String PROP_DIGEST = "ro.yasvara.boot.digest";

    /** Test hook: when non-null, returned as-is and property reads are skipped. */
    static volatile Map<String, String> sOverrideClaims;

    private YasvaraRkpClaims() {}

    /** Returns the extra claims for the unverified info map; empty when disabled/guard fails. */
    public static Map<String, String> claims() {
        Map<String, String> override = sOverrideClaims;
        if (override != null) return override;
        if (!enabled()) return Collections.emptyMap();
        String digest = prop(PROP_DIGEST);
        if (!isCanonicalDigest(digest)) return Collections.emptyMap();
        Map<String, String> claims = new LinkedHashMap<>();
        claims.put("vb_state", "green");
        claims.put("bootloader_state", "locked");
        claims.put("vbmeta_digest", digest);
        return claims;
    }

    private static boolean enabled() {
        if ("0".equals(prop(PROP_TRICKY))) return false;
        return "1".equals(prop(PROP_SPOOF));
    }

    private static String prop(String key) {
        try {
            return SystemProperties.get(key, "");
        } catch (RuntimeException ignored) {
            return "";
        }
    }

    private static boolean isCanonicalDigest(String value) {
        int len;
        if (value == null || ((len = value.length()) != 64 && len != 128)) return false;
        boolean nonZero = false;
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) return false;
            if (c != '0') nonZero = true;
        }
        return nonZero;
    }
}
