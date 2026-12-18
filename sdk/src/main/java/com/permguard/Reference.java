// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;

/**
 * A reference to what a Plane holds: the Plane's identifier, then {@code tenants/{tenant}}, then, on a
 * Control or Data Plane only, the resource profile {@code profile/native} and {@code zones/{zone}},
 * then, on a Control Plane only, {@code ledgers/{ledger}} and an optional {@code @{ref}}:
 * {@code permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline}.
 * {@code native} is the one profile: another, none where a zone follows, or {@code profile/*} is
 * refused {@code invalid_argument}, never read as {@code native}.
 */
public final class Reference {
    private static final Pattern CATALOG_NAME = Pattern.compile("[a-z][a-z0-9_-]{1,61}[a-z0-9]");
    private static final Pattern REF_SEGMENT = Pattern.compile("[a-z]([a-z0-9_-]{0,61}[a-z0-9])?");
    private static final List<String> PLANES =
            List.of("authority-plane", "audit-plane", "inventory-plane", "control-plane", "data-plane");

    private final String text;
    private final Identifier identifier;
    private final String tenant;
    private final String zone;
    private final String ledger;
    private final String ref;

    private Reference(String text, Identifier identifier, String tenant, String zone, String ledger, String ref) {
        this.text = text;
        this.identifier = identifier;
        this.tenant = tenant;
        this.zone = zone;
        this.ledger = ledger;
        this.ref = ref;
    }

    /** The reference {@code text} names, refused {@code invalid_argument} unless it is in canonical form. */
    public static Reference parse(String text) {
        String rest = Identifier.front(text);
        Identifier.check(text, rest != null, "a reference names a Plane and a tenant");
        int at = rest.indexOf('@');
        String path = at < 0 ? rest : rest.substring(0, at);
        Identifier.check(text, !path.endsWith("/"), "no trailing `/`");
        String[] segments = path.split("/", -1);
        Identifier.check(text, segments.length >= 4 && PLANES.contains(segments[3]),
                "a reference starts with an Authority, Audit, Inventory, Control or Data Plane");
        String kind = segments[3];
        int named = switch (kind) {
            case "control-plane", "data-plane" -> 1;
            case "authority-plane" -> 0;
            default -> segments.length > 4 && !segments[4].equals("tenants") ? 1 : 0;
        };
        Identifier.check(text, segments.length >= 4 + named, "a " + kind + " always has a name");
        String[] plane = Arrays.copyOfRange(segments, 0, 4 + named);
        String[] below = Arrays.copyOfRange(segments, 4 + named, segments.length);
        Identifier identifier = Identifier.of(text, plane);
        Identifier.check(text, below.length >= 2 && below[0].equals("tenants") && Identifier.isTenant(below[1]),
                "a reference names its tenant: tenants/{tenant}");
        String[] after = Arrays.copyOfRange(below, 2, below.length);
        String zone = null;
        String ledger = null;
        if (after.length > 0) {
            // Only a Control or Data Plane holds zones, each under `profile/native`, and only a
            // Control Plane a zone's ledgers.
            Identifier.check(text, kind.equals("control-plane") || kind.equals("data-plane"),
                    "only a Control or Data Plane takes a profile and zones");
            Identifier.check(text, after.length >= 2 && after[0].equals("profile") && after[1].equals("native"),
                    "a zone follows the resource profile `profile/native`, the only one");
            Identifier.check(text, (after.length == 4 || after.length == 6) && after[2].equals("zones"),
                    "the profile is followed by zones/{zone}");
            zone = catalog(text, after[3], "zone");
            if (after.length == 6) {
                Identifier.check(text, kind.equals("control-plane") && after[4].equals("ledgers"),
                        "ledgers/{ledger} only below a Control Plane's zone");
                ledger = catalog(text, after[5], "ledger");
            }
        }
        String ref = null;
        if (at >= 0) {
            ref = rest.substring(at + 1);
            Identifier.check(text, ledger != null, "a ref only after a ledger");
            Identifier.check(text, !ref.isEmpty() && ref.length() <= 255, "a ref of 1 to 255 characters");
            for (String segment : ref.split("/", -1)) {
                Identifier.check(text, REF_SEGMENT.matcher(segment).matches(), "a ref's segments are [a-z0-9_-]");
            }
        }
        return new Reference(text, identifier, below[1], zone, ledger, ref);
    }

    private static String catalog(String text, String value, String what) {
        Identifier.check(text, Identifier.isUuid(value) || CATALOG_NAME.matcher(value).matches(),
                "a " + what + " is a catalog name or an id in lower case");
        return value;
    }

    /** The Plane that holds what the reference names: what a token's {@code resource} is. */
    public Identifier identifier() { return identifier; }
    /** The tenant. */
    public String tenant() { return tenant; }
    /** The zone, by name or id, {@code null} when the reference stops at the tenant. */
    public String zone() { return zone; }
    /** The ledger, by name or id, {@code null} when there is none. */
    public String ledger() { return ledger; }
    /** The ref after {@code @}, {@code null} when there is none. */
    public String ref() { return ref; }

    @Override
    public String toString() { return text; }

    @Override
    public boolean equals(Object other) {
        return other instanceof Reference reference && reference.text.equals(text);
    }

    @Override
    public int hashCode() { return text.hashCode(); }
}
