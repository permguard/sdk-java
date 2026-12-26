// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * What a Plane holds, named below its Permguard ID: the Plane's identifier, then {@code tenants/{tenant}},
 * then, on a Control or Data Plane only, the resource profile {@code profile/native} and
 * {@code zones/{zone}}, then, on a Control Plane only, {@code ledgers/{ledger}} and an optional
 * {@code @{ref}}:
 * {@code permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline}.
 * {@code native} is the one profile: another, none where a zone follows, or {@code profile/*} is
 * refused {@code invalid_argument}, never read as {@code native}.
 *
 * <p>A reference is read with {@link #parse} or built from its parts with {@link #of}, which writes the
 * canonical text and refuses what {@link #parse} refuses of it.
 */
public final class Reference {
    private static final Pattern CATALOG_NAME = Pattern.compile("[a-z][a-z0-9_-]{1,61}[a-z0-9]");
    private static final Pattern REF_SEGMENT = Pattern.compile("[a-z]([a-z0-9_-]{0,61}[a-z0-9])?");
    private static final int REF_LONGEST = 255;
    private static final String NATIVE = "native";
    private static final List<Kind> PLANES =
            List.of(Kind.AUTHORITY_PLANE, Kind.AUDIT_PLANE, Kind.INVENTORY_PLANE, Kind.CONTROL_PLANE, Kind.DATA_PLANE);

    private final String text;
    private final PermguardId identifier;
    private final Tenant tenant;
    private final String zone;
    private final String ledger;
    private final String ref;

    private Reference(String text, PermguardId identifier, Tenant tenant, String zone, String ledger, String ref) {
        this.text = text;
        this.identifier = identifier;
        this.tenant = tenant;
        this.zone = zone;
        this.ledger = ledger;
        this.ref = ref;
    }

    /** The reference {@code text} names, refused {@code invalid_argument} unless it is in canonical form. */
    public static Reference parse(String text) {
        try {
            String[] split = Grammar.split(text, PermguardId.SCHEME, Reason.SCHEME);
            String path = split[1];
            Grammar.check(path != null, Reason.SHAPE);
            String[] all = path.split("/", -1);
            Grammar.check(all.length >= 4, Reason.SHAPE);
            // The tenant is read first, so that a text of the form before Permguard IDs is refused for its
            // missing tenant; the Plane's identifier ends where its kind says.
            Grammar.tenantSegment(all[2]);
            Kind kind = Kind.of(all[3]);
            Grammar.check(kind != null, Reason.KIND);
            String[] own = Arrays.copyOfRange(all, 0, Math.min(kind.naming() == Kind.Naming.NEVER ? 4 : 5, all.length));
            for (String segment : own) {
                Grammar.check(!segment.isEmpty(), Reason.EMPTY_SEGMENT);
            }
            PermguardId plane = PermguardId.of(split[0], own);
            return below(text, plane, path.substring(String.join("/", own).length()));
        } catch (Grammar.Invalid invalid) {
            throw Grammar.refused("a reference", String.valueOf(text), invalid.reason);
        }
    }

    /** The reference to {@code tenant} on {@code plane}: {@code {plane}/tenants/{tenant}}. */
    public static Reference of(PermguardId plane, Tenant tenant) {
        return of(plane, tenant, null, null, null);
    }

    /** The reference to the zone {@code zone} of {@code tenant} on the Control or Data Plane {@code plane}. */
    public static Reference of(PermguardId plane, Tenant tenant, String zone) {
        return of(plane, tenant, zone, null, null);
    }

    /** The reference to the ledger {@code ledger} of the zone {@code zone} on the Control Plane {@code plane}. */
    public static Reference of(PermguardId plane, Tenant tenant, String zone, String ledger) {
        return of(plane, tenant, zone, ledger, null);
    }

    /**
     * The reference to {@code tenant} on {@code plane}, and below it, in the native form, its {@code zone},
     * the zone's {@code ledger} and the ledger's {@code ref}, each {@code null} when the reference stops
     * before it: refused {@code invalid_argument} as {@link #parse} refuses the text it writes, such as a
     * zone on a Plane that holds none, a ledger without its zone, or a ref without a ledger.
     */
    public static Reference of(PermguardId plane, Tenant tenant, String zone, String ledger, String ref) {
        Objects.requireNonNull(plane, "plane");
        Objects.requireNonNull(tenant, "tenant");
        var text = new StringBuilder().append(plane).append('/').append(Grammar.TENANTS).append('/').append(tenant);
        if (zone != null) text.append("/profile/").append(NATIVE).append("/zones/").append(zone);
        if (ledger != null) text.append("/ledgers/").append(ledger);
        if (ref != null) text.append('@').append(ref);
        var reference = parse(text.toString());
        // A part holding `/` or `@` could be read as another part: each part is read back as given.
        boolean catalog = Objects.equals(zone, reference.zone) && Objects.equals(ledger, reference.ledger);
        if (!catalog || !Objects.equals(ref, reference.ref)) {
            throw Grammar.refused("a reference", text.toString(), catalog ? Reason.REF_NAME : Reason.CATALOG_NAME);
        }
        return reference;
    }

    /** The reference whose Plane is {@code plane} and whose text after it is {@code below}, {@code /} first. */
    private static Reference below(String text, PermguardId plane, String below) {
        int at = below.indexOf('@');
        String path = at < 0 ? below : below.substring(0, at);
        String ref = at < 0 ? null : below.substring(at + 1);
        Grammar.check(!path.endsWith("/"), Reason.TRAILING_SLASH);
        Grammar.check(PLANES.contains(plane.kind()), Reason.NOT_A_PLANE);
        Grammar.check(path.startsWith("/"), Reason.SHAPE);
        String[] parts = Grammar.segments(path.substring(1));
        Grammar.check(parts.length >= 2 && parts[0].equals(Grammar.TENANTS), Reason.SHAPE);
        Tenant tenant = Tenant.of(parts[1]);
        Grammar.check(tenant != null, Reason.TENANT);
        boolean holdsZones = plane.kind() == Kind.CONTROL_PLANE || plane.kind() == Kind.DATA_PLANE;
        boolean holdsLedgers = plane.kind() == Kind.CONTROL_PLANE;
        List<String> after = List.of(parts).subList(2, parts.length);
        String zone = null;
        String ledger = null;
        if (!after.isEmpty()) {
            // Only a Control or Data Plane holds zones, each under `profile/native`, and only a Control
            // Plane a zone's ledgers.
            Grammar.check(holdsZones || !after.get(0).equals("profile"), Reason.PROFILE_NOT_HERE);
            Grammar.check(!(holdsZones && after.get(0).equals("zones")), Reason.PROFILE_REQUIRED);
            Grammar.check(!(after.get(0).equals("profile") && after.size() >= 2 && !after.get(1).equals(NATIVE)),
                    Reason.PROFILE_OTHER);
            boolean native4 = holdsZones && after.size() == 4;
            boolean native6 = holdsLedgers && after.size() == 6 && after.get(4).equals("ledgers");
            Grammar.check((native4 || native6) && after.get(0).equals("profile") && after.get(2).equals("zones"),
                    Reason.SHAPE);
            zone = catalog(after.get(3));
            if (native6) ledger = catalog(after.get(5));
        }
        if (ref != null) {
            Grammar.check(ledger != null, Reason.SHAPE);
            Grammar.check(isRef(ref), Reason.REF_NAME);
        }
        return new Reference(text, plane, tenant, zone, ledger, ref);
    }

    /** A zone or a ledger: its id, a UUID in lower case, or a name the catalog accepts. */
    private static String catalog(String value) {
        Grammar.check(Grammar.isUuid(value) || CATALOG_NAME.matcher(value).matches(), Reason.CATALOG_NAME);
        return value;
    }

    /** A ref: {@code /}-separated segments of {@code a-z 0-9 - _}, each starting with a letter, 1 to 255 bytes in all. */
    private static boolean isRef(String ref) {
        if (ref.isEmpty() || Grammar.bytes(ref) > REF_LONGEST) return false;
        for (String segment : ref.split("/", -1)) {
            if (!REF_SEGMENT.matcher(segment).matches()) return false;
        }
        return true;
    }

    /** The Plane that holds what the reference names: what a token's {@code resource} is. */
    public PermguardId identifier() { return identifier; }
    /** The tenant. */
    public Tenant tenant() { return tenant; }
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
