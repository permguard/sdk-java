// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;

/**
 * What an operation acts on, in its one canonical form: {@code host}, {@code plane/<plane>},
 * {@code plane/<plane>/tenant/<tenant>}, and on a Control or Data Plane
 * {@code plane/<plane>/tenant/<tenant>/profile/native/zone/<zone>[/ledger/<ledger>]}.
 * The resource profile {@code native} is checked and kept in none of the parts: another profile, none
 * where a zone follows, {@code profile/*} and today's {@code plane/<plane>/zone/…} are refused
 * {@code invalid_argument}.
 */
public final class Resource {
    /** A component of a resource: 1 to 128 characters of {@code A-Z a-z 0-9 - _ . :}. */
    static final Pattern COMPONENT = Pattern.compile("[A-Za-z0-9._:-]{1,128}");
    static final List<String> ZONE_PLANES = List.of("control", "data");

    /** The level a resource names. */
    public enum Type { HOST, PLANE, TENANT, ZONE, LEDGER }

    /** The parts, the Plane first: empty for {@code host}, then plane, tenant, zone and ledger. */
    final List<String> parts;

    private Resource(List<String> parts) {
        this.parts = parts;
    }

    /** The resource {@code text} names, refused {@code invalid_argument} unless it is in canonical form. */
    public static Resource parse(String text) {
        return new Resource(partsOf(text, Refusal.INVALID_ARGUMENT));
    }

    /** The parts of {@code text}, refused with {@code code}. */
    static List<String> partsOf(String text, String code) {
        if (text == null) throw refused("null", "no text", code);
        String[] parts = text.split("/", -1);
        for (String part : parts) {
            if (!COMPONENT.matcher(part).matches()) {
                throw refused(text, "a component is 1 to 128 characters of A-Z a-z 0-9 - _ . :", code);
            }
        }
        if (parts.length == 1 && parts[0].equals("host")) return List.of();
        check(text, parts.length >= 2 && parts[0].equals("plane"), "a resource is `host` or `plane/<plane>…`", code);
        String plane = parts[1];
        String[] rest = Arrays.copyOfRange(parts, 2, parts.length);
        if (rest.length == 0) return List.of(plane);
        check(text, rest[0].equals("tenant") && rest.length >= 2 && Tenant.of(rest[1]) != null,
                "a Plane is followed by tenant/<tenant>: `platform` or an Account ID, 16 decimal digits", code);
        String tenant = rest[1];
        String[] below = Arrays.copyOfRange(rest, 2, rest.length);
        if (below.length == 0) return List.of(plane, tenant);
        // Below the tenant: the profile, `native`, then a zone and maybe its ledger, on a Control or
        // Data Plane only; no zone without the profile first, no profile without a zone after it.
        check(text, ZONE_PLANES.contains(plane), "only a Control or Data Plane holds zones", code);
        check(text, below[0].equals("profile") && below.length >= 2 && below[1].equals("native"),
                "a zone follows the resource profile `profile/native`, the only one", code);
        check(text, (below.length == 4 || below.length == 6) && below[2].equals("zone"),
                "the profile is followed by zone/<zone>", code);
        if (below.length == 4) return List.of(plane, tenant, below[3]);
        check(text, below[4].equals("ledger"), "a zone is followed by ledger/<ledger>", code);
        return List.of(plane, tenant, below[3], below[5]);
    }

    /** The level it names. */
    public Type type() {
        return Type.values()[parts.size()];
    }

    /** The Plane, {@code null} for {@code host}. */
    public String plane() { return part(0); }
    /** The tenant, {@code null} above it. */
    public String tenant() { return part(1); }
    /** The zone's id, {@code null} above it. */
    public String zone() { return part(2); }
    /** The ledger's id, {@code null} above it. */
    public String ledger() { return part(3); }

    private String part(int index) {
        return index < parts.size() ? parts.get(index) : null;
    }

    @Override
    public String toString() {
        if (parts.isEmpty()) return "host";
        var text = new StringBuilder("plane/").append(parts.get(0));
        if (parts.size() > 1) text.append("/tenant/").append(parts.get(1));
        if (parts.size() > 2) text.append("/profile/native/zone/").append(parts.get(2));
        if (parts.size() > 3) text.append("/ledger/").append(parts.get(3));
        return text.toString();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Resource resource && resource.parts.equals(parts);
    }

    @Override
    public int hashCode() { return parts.hashCode(); }

    static void check(String text, boolean condition, String why, String code) {
        if (!condition) throw refused(text, why, code);
    }

    static Refusal refused(String text, String why, String code) {
        return new Refusal("validation", code, text + ": " + why, null, null, null);
    }
}
