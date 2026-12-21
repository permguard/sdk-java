// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * A workload identifier in its one canonical form, {@code permguard://{org}/{partition}/{region}/{kind}[/{name}]},
 * with a tenant and a principal for the identifiers under {@code authority-plane/tenants/} and
 * {@code application/tenants/}. Any other spelling is refused, never normalised: {@link #parse}
 * throws a {@link Refusal} of code {@link Refusal#INVALID_ARGUMENT}.
 */
public final class Identifier {
    static final String SCHEME = "permguard://";
    static final int MAX_BYTES = 2048;

    private static final Pattern UUID =
            Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern SEGMENT = Pattern.compile("[a-z0-9][a-z0-9-]{0,62}");
    private static final Pattern LABEL = Pattern.compile("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");
    private static final List<String> PRINCIPALS = List.of("identity", "service-account");

    /** Whether a kind's identifier takes a name: always, never, or only an Audit or Inventory Plane's successor. */
    enum Naming { ALWAYS, NEVER, SUCCESSOR }

    /** The kinds, always the fourth segment, and how each is named. */
    static final Map<String, Naming> KINDS = Map.of(
            "platform-plane", Naming.NEVER,
            "authority-plane", Naming.NEVER,
            "audit-plane", Naming.SUCCESSOR,
            "inventory-plane", Naming.SUCCESSOR,
            "control-plane", Naming.ALWAYS,
            "data-plane", Naming.ALWAYS,
            "host", Naming.ALWAYS,
            "application", Naming.ALWAYS,
            "tenant-plane", Naming.NEVER,
            // An unfederated Host: named by its host_id, as a Host is, and admitted nowhere a Host is.
            "infrastructure-host", Naming.ALWAYS);

    private final String text;
    private final String org;
    private final String partition;
    private final String region;
    private final String kind;
    private final String tenant;
    private final String principal;
    private final String name;

    private Identifier(String org, String partition, String region, String kind,
            String tenant, String principal, String name) {
        this.org = org;
        this.partition = partition;
        this.region = region;
        this.kind = kind;
        this.tenant = tenant;
        this.principal = principal;
        this.name = name;
        var path = new StringBuilder(SCHEME).append(org).append('/').append(partition)
                .append('/').append(region).append('/').append(kind);
        if (tenant != null) path.append("/tenants/").append(tenant);
        if (principal != null) path.append('/').append(principal);
        if (name != null) path.append('/').append(name);
        this.text = path.toString();
    }

    /** The identifier {@code text} names, refused {@code invalid_argument} unless it is in canonical form. */
    public static Identifier parse(String text) {
        String path = front(text);
        if (path == null || path.endsWith("/")) throw refused(text, "an identifier has a path and no trailing `/`");
        return of(text, path.split("/", -1));
    }

    /** The trust domain. */
    public String org() { return org; }
    /** {@code global}, or the UUID of a dedicated partition. */
    public String partition() { return partition; }
    /** Where the workload was created. */
    public String region() { return region; }
    /** What the workload is: {@code data-plane}, {@code application}, … */
    public String kind() { return kind; }
    /** The tenant of a principal or of a tenant's application, else {@code null}. */
    public String tenant() { return tenant; }
    /** {@code identity} or {@code service-account} for a principal, else {@code null}. */
    public String principal() { return principal; }
    /** The name, {@code null} for a kind one per partition. */
    public String name() { return name; }

    /** The segments after {@code {org}/{partition}/}, as a prefix compares them. */
    List<String> path() {
        var path = new java.util.ArrayList<>(List.of(region, kind));
        if (tenant != null) path.addAll(List.of("tenants", tenant));
        if (principal != null) path.add(principal);
        if (name != null) path.add(name);
        return path;
    }

    @Override
    public String toString() { return text; }

    @Override
    public boolean equals(Object other) {
        return other instanceof Identifier identifier && identifier.text.equals(text);
    }

    @Override
    public int hashCode() { return text.hashCode(); }

    /** The identifier of {@code org} whose segments after it are {@code segments}. */
    static Identifier of(String text, String[] segments) {
        if (segments.length < 4 || Arrays.asList(segments).contains("")) {
            throw refused(text, "an identifier is {org}/{partition}/{region}/{kind}[/…], no segment empty");
        }
        String org = segments[0];
        String partition = segments[1];
        String region = segments[2];
        String kind = segments[3];
        if (!isPartition(partition)) throw refused(text, "the partition is `global` or a UUID in lower case");
        if (!SEGMENT.matcher(region).matches()) throw refused(text, "the region is [a-z0-9-], 1 to 63 characters");
        Naming naming = KINDS.get(kind);
        if (naming == null) throw refused(text, "`" + kind + "` is not a kind");
        String[] tail = Arrays.copyOfRange(segments, 4, segments.length);
        if (kind.equals("authority-plane") && tail.length == 4) {
            check(text, tail[0].equals("tenants") && isTenant(tail[1]) && PRINCIPALS.contains(tail[2])
                    && isName(tail[3]), "a principal is tenants/{tenant}/{identity|service-account}/{name}");
            return new Identifier(org, partition, region, kind, tail[1], tail[2], tail[3]);
        }
        if (kind.equals("application") && tail.length == 3) {
            check(text, tail[0].equals("tenants") && isTenant(tail[1]) && !tail[1].equals("administration")
                    && isName(tail[2]), "a tenant's application is tenants/{tenant}/{name}, never of `administration`");
            return new Identifier(org, partition, region, kind, tail[1], null, tail[2]);
        }
        if (tail.length == 0) {
            check(text, naming != Naming.ALWAYS, "a " + kind + " always has a name");
            return new Identifier(org, partition, region, kind, null, null, null);
        }
        check(text, tail.length == 1 && naming != Naming.NEVER && isName(tail[0]),
                naming == Naming.NEVER ? "a " + kind + " takes no name" : "a name is one segment of [a-z0-9-], never `tenants`");
        if (kind.equals("host") || kind.equals("infrastructure-host")) check(text, UUID.matcher(tail[0]).matches(), "a host's name is its host_id, a UUID");
        return new Identifier(org, partition, region, kind, null, null, tail[0]);
    }

    /**
     * The path after {@code permguard://}, its org checked and kept as the first segment; {@code null}
     * when there is no path. The checks every form shares: the bound, the scheme, no {@code %},
     * {@code *}, query or fragment.
     */
    static String front(String text) {
        if (text == null) throw refused("null", "no text");
        if (text.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) throw refused(text, "longer than 2048 bytes");
        if (!text.startsWith(SCHEME)) throw refused(text, "the scheme is `permguard://`, in lower case");
        String rest = text.substring(SCHEME.length());
        for (char c : new char[] {'%', '*', '?', '#'}) {
            if (rest.indexOf(c) >= 0) throw refused(text, "`" + c + "` is never in an identifier");
        }
        int slash = rest.indexOf('/');
        String org = slash < 0 ? rest : rest.substring(0, slash);
        if (!isOrg(org)) throw refused(text, "the org is a DNS name in lower case: no port, no user, no trailing dot");
        return slash < 0 ? null : rest;
    }

    static boolean isOrg(String text) {
        if (text.length() > 253) return false;
        String[] labels = text.split("\\.", -1);
        for (String label : labels) {
            if (!LABEL.matcher(label).matches()) return false;
        }
        return !labels[labels.length - 1].chars().allMatch(Character::isDigit);
    }

    static boolean isPartition(String text) {
        return text.equals("global") || UUID.matcher(text).matches();
    }

    static boolean isTenant(String text) {
        return text.equals("administration") || text.equals("application") || UUID.matcher(text).matches();
    }

    static boolean isUuid(String text) {
        return UUID.matcher(text).matches();
    }

    static boolean isSegment(String text) {
        return SEGMENT.matcher(text).matches();
    }

    static boolean isName(String text) {
        return !text.equals("tenants") && SEGMENT.matcher(text).matches();
    }

    static void check(String text, boolean condition, String why) {
        if (!condition) throw refused(text, why);
    }

    static Refusal refused(String text, String why) {
        return new Refusal("validation", Refusal.INVALID_ARGUMENT, text + ": " + why, null, null, null);
    }
}
