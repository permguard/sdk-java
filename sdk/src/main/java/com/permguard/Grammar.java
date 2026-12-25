// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.nio.charset.StandardCharsets;

/**
 * The steps every form of a Permguard ID shares, as Permguard's crate {@code permguard-id} takes
 * them, in its order, so that each refusal names the same {@link Reason}: the checks on the whole
 * text, the org, the segments, and the tenant and the kind at their fixed positions.
 */
final class Grammar {
    /** The segment that opens what a Plane holds of a tenant, in a reference: never a name. */
    static final String TENANTS = "tenants";
    /** The kind of the form before Permguard IDs that is no kind any more: an application. */
    private static final String KIND_BEFORE = "application";
    private static final int SEGMENT_LONGEST = 63;
    private static final int ORG_LONGEST = 253;

    private Grammar() {}

    /** A text that is not the form it was read as, for {@code reason}; made a {@link Refusal} where the text is known. */
    static final class Invalid extends RuntimeException {
        final transient Reason reason;

        Invalid(Reason reason) {
            super(reason.token(), null, false, false);
            this.reason = reason;
        }
    }

    static Invalid invalid(Reason reason) {
        return new Invalid(reason);
    }

    static void check(boolean condition, Reason reason) {
        if (!condition) throw new Invalid(reason);
    }

    /** {@code text} refused as {@code noun}, such as "an identifier", for {@code reason}: always {@code invalid_argument}. */
    static Refusal refused(String noun, String text, Reason reason) {
        String message = reason == Reason.TOO_LONG
                // Never quoted back whole: the bound is what keeps a log line short.
                ? noun + " of " + bytes(text) + " bytes is refused: " + reason.sentence()
                : "`" + text + "` is not " + noun + ": " + reason.sentence();
        return new Refusal("validation", Refusal.INVALID_ARGUMENT, message, null, null, null, reason);
    }

    static int bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8).length;
    }

    /** The org and the path after it: {@code [org, path]}, the path {@code null} when there is no {@code /}. */
    static String[] split(String text, String scheme, Reason wrongScheme) {
        check(text != null, Reason.SHAPE);
        check(bytes(text) <= PermguardId.MAX_BYTES, Reason.TOO_LONG);
        check(text.startsWith(scheme), wrongScheme);
        String rest = text.substring(scheme.length());
        check(rest.indexOf('%') < 0, Reason.ENCODED);
        check(rest.indexOf('*') < 0, Reason.WILDCARD);
        check(rest.indexOf('?') < 0 && rest.indexOf('#') < 0, Reason.QUERY_OR_FRAGMENT);
        int slash = rest.indexOf('/');
        String org = slash < 0 ? rest : rest.substring(0, slash);
        check(isOrg(org), Reason.ORG);
        return new String[] {org, slash < 0 ? null : rest.substring(slash + 1)};
    }

    /** The {@code /}-separated segments of {@code path}, none empty. */
    static String[] segments(String path) {
        String[] segments = path.split("/", -1);
        for (String segment : segments) {
            check(!segment.isEmpty(), Reason.EMPTY_SEGMENT);
        }
        return segments;
    }

    /** The fourth segment: a tenant. A kind there, or the kind {@code application} of before, is the form before Permguard IDs. */
    static Tenant tenantSegment(String text) {
        Tenant tenant = Tenant.of(text);
        if (tenant == null) {
            throw new Invalid(Kind.of(text) != null || text.equals(KIND_BEFORE) ? Reason.NO_TENANT : Reason.TENANT);
        }
        return tenant;
    }

    /** The fifth segment: a kind, of {@code tenant} when the kind is only ever {@code platform}'s. */
    static Kind kindOf(String text, Tenant tenant) {
        Kind kind = Kind.of(text);
        check(kind != null, Reason.KIND);
        check(!kind.platformOnly() || tenant.isPlatform(), Reason.PLATFORM_KIND);
        return kind;
    }

    /** A DNS name in lower-case ASCII, with no port, no user and no trailing dot, whose last label is not all digits. */
    static boolean isOrg(String text) {
        if (text.length() > ORG_LONGEST) return false;
        String[] labels = text.split("\\.", -1);
        for (String label : labels) {
            if (!isLabel(label)) return false;
        }
        return !labels[labels.length - 1].chars().allMatch(c -> c >= '0' && c <= '9');
    }

    private static boolean isLabel(String text) {
        return isSegment(text) && !text.endsWith("-");
    }

    /** A plain segment, such as a region: {@code [a-z0-9-]}, 1 to 63 characters, not starting with {@code -}. */
    static boolean isSegment(String text) {
        if (text.isEmpty() || text.length() > SEGMENT_LONGEST || text.startsWith("-")) return false;
        return text.chars().allMatch(c -> (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-');
    }

    /** {@code global}, or a UUID in lower case: a dedicated partition. */
    static boolean isPartition(String text) {
        return text.equals("global") || isUuid(text);
    }

    /** Whether {@code text} has a UUID's shape, read as bytes: 36 of them, hyphens at 8, 13, 18 and 23. */
    static boolean uuidShaped(String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        return bytes.length == 36 && bytes[8] == '-' && bytes[13] == '-' && bytes[18] == '-' && bytes[23] == '-';
    }

    /** A UUID of any version in its one spelling: lower-case hexadecimal, 8-4-4-4-12. */
    static boolean isUuid(String text) {
        if (text.length() != 36 || !uuidShaped(text)) return false;
        for (int at = 0; at < text.length(); at++) {
            char c = text.charAt(at);
            boolean hyphen = at == 8 || at == 13 || at == 18 || at == 23;
            if (!hyphen && !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    /** A UUID v7 of the RFC variant, in its one spelling. */
    static boolean isUuidV7(String text) {
        return isUuid(text) && text.charAt(14) == '7' && "89ab".indexOf(text.charAt(19)) >= 0;
    }
}
