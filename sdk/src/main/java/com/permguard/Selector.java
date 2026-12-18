// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.util.List;

/**
 * The selector of an element of a token's {@code authorization_details}: a {@link Resource} exactly,
 * a resource and everything under it ({@code …/*}), a tenant's native resources
 * ({@code plane/<plane>/tenant/<tenant>/profile/native/*}), or every tenant but {@code administration}
 * on a Plane ({@code plane/<plane>/tenant/*}). It covers resources segment by segment. A text that
 * is not one is refused {@link Refusal#INVALID_SELECTOR}: another profile, none where a zone follows,
 * {@code profile/*}, and a {@code *} anywhere but at the end.
 */
public final class Selector {
    /** How a selector covers. */
    public enum Form {
        /** One resource; {@code plane/authority} alone covers its tenants too. */
        EXACTLY,
        /** A resource and everything under it. */
        UNDER,
        /** A tenant's native resources on a Control or Data Plane: its zones and their ledgers. */
        NATIVE,
        /** Every tenant but {@code administration} on a Plane. */
        EVERY_TENANT
    }

    private final String text;
    private final Form form;
    private final List<String> parts;

    private Selector(String text, Form form, List<String> parts) {
        this.text = text;
        this.form = form;
        this.parts = parts;
    }

    /** The selector {@code text} names, refused {@code invalid_selector} unless it is in canonical form. */
    public static Selector parse(String text) {
        if (text == null || !text.endsWith("/*")) {
            return new Selector(text, Form.EXACTLY, Resource.partsOf(text, Refusal.INVALID_SELECTOR));
        }
        String above = text.substring(0, text.length() - 2);
        String[] parts = above.split("/", -1);
        for (String part : parts) {
            Resource.check(text, Resource.COMPONENT.matcher(part).matches(),
                    "`*` only ends a selector, after components of A-Z a-z 0-9 - _ . :", Refusal.INVALID_SELECTOR);
        }
        if (parts.length == 3 && parts[0].equals("plane") && parts[2].equals("tenant")) {
            return new Selector(text, Form.EVERY_TENANT, List.of(parts[1]));
        }
        if (parts.length == 6 && parts[0].equals("plane") && parts[2].equals("tenant") && parts[4].equals("profile")) {
            Resource.check(text, Resource.ZONE_PLANES.contains(parts[1]) && parts[5].equals("native")
                    && Identifier.isTenant(parts[3]),
                    "a Control or Data Plane's tenant, then `profile/native`, the only profile",
                    Refusal.INVALID_SELECTOR);
            return new Selector(text, Form.NATIVE, List.of(parts[1], parts[3]));
        }
        List<String> resource = Resource.partsOf(above, Refusal.INVALID_SELECTOR);
        // `plane/authority/tenant/<tenant>` never takes `/*`: `plane/authority` covers it.
        Resource.check(text, !(resource.size() == 2 && resource.get(0).equals("authority")),
                "`plane/authority/tenant/<tenant>` never takes `/*`", Refusal.INVALID_SELECTOR);
        return new Selector(text, Form.UNDER, resource);
    }

    /** Whether this selector covers {@code resource}, compared segment by segment. */
    public boolean covers(Resource resource) {
        List<String> at = resource.parts;
        return switch (form) {
            // `plane/authority` alone is the whole Authority Plane, its tenants included.
            case EXACTLY -> parts.equals(List.of("authority")) ? atOrAbove(parts, at) : parts.equals(at);
            case UNDER -> atOrAbove(parts, at);
            case NATIVE -> at.size() >= 3 && at.subList(0, 2).equals(parts);
            case EVERY_TENANT -> at.size() >= 2 && at.get(0).equals(parts.get(0)) && !at.get(1).equals("administration");
        };
    }

    private static boolean atOrAbove(List<String> upper, List<String> lower) {
        if (upper.isEmpty() || lower.isEmpty()) return upper.equals(lower);
        return upper.size() <= lower.size() && lower.subList(0, upper.size()).equals(upper);
    }

    /** How it covers. */
    public Form form() { return form; }
    /** The Plane, {@code null} for {@code host}. */
    public String plane() { return part(0); }
    /** The tenant, {@code null} when it names none. */
    public String tenant() { return form == Form.EVERY_TENANT ? null : part(1); }
    /** The zone's id, {@code null} when it names none. */
    public String zone() { return form == Form.EXACTLY || form == Form.UNDER ? part(2) : null; }
    /** The ledger's id, {@code null} when it names none. */
    public String ledger() { return form == Form.EXACTLY || form == Form.UNDER ? part(3) : null; }

    private String part(int index) {
        return index < parts.size() ? parts.get(index) : null;
    }

    @Override
    public String toString() { return text; }

    @Override
    public boolean equals(Object other) {
        return other instanceof Selector selector && selector.text.equals(text);
    }

    @Override
    public int hashCode() { return text.hashCode(); }
}
