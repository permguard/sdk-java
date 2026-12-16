// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.util.Arrays;
import java.util.List;

/**
 * An identifier prefix: whole segments ending with {@code /}, from {@code permguard://{org}/{partition}/}
 * down, such as {@code permguard://acme.com/global/eu-west-1/data-plane/}. It covers an identifier
 * segment by segment, never part of a name. A text that is not one is refused {@code invalid_argument}.
 */
public final class Prefix {
    private final String text;
    private final String org;
    private final String partition;
    private final List<String> segments;

    private Prefix(String text, String org, String partition, List<String> segments) {
        this.text = text;
        this.org = org;
        this.partition = partition;
        this.segments = segments;
    }

    /** The prefix {@code text} names, refused {@code invalid_argument} unless it is in canonical form. */
    public static Prefix parse(String text) {
        String rest = Identifier.front(text);
        int slash = rest == null ? -1 : rest.indexOf('/');
        String path = slash < 0 ? "" : rest.substring(slash + 1);
        Identifier.check(text, path.endsWith("/") && !path.equals("/"), "a prefix ends with `/` after its partition");
        String[] all = path.substring(0, path.length() - 1).split("/", -1);
        Identifier.check(text, !Arrays.asList(all).contains("") && Identifier.isPartition(all[0]),
                "a prefix holds whole segments from its partition, `global` or a UUID");
        for (int index = 1; index < all.length; index++) {
            Identifier.check(text, Identifier.isSegment(all[index]), "a segment is [a-z0-9-], 1 to 63 characters");
        }
        if (all.length >= 3) {
            String kind = all[2];
            Identifier.check(text, Identifier.KINDS.containsKey(kind), "`" + kind + "` is not a kind");
            // A prefix covers some identifier longer than itself that starts with its segments.
            Identifier.check(text, !kind.equals("platform-plane") && !kind.equals("tenant-plane"),
                    "a " + kind + " has nothing under it");
            String[] tail = Arrays.copyOfRange(all, 3, all.length);
            if (tail.length > 0) {
                Identifier.check(text, (kind.equals("application") || kind.equals("authority-plane"))
                        && tail[0].equals("tenants"), "only `tenants/` follows a kind in a prefix");
                if (tail.length >= 2) {
                    Identifier.check(text, Identifier.isTenant(tail[1]), "`" + tail[1] + "` is not a tenant");
                    if (kind.equals("application")) {
                        Identifier.check(text, tail.length == 2 && !tail[1].equals("administration"),
                                "`administration` has no applications");
                    } else {
                        Identifier.check(text, tail.length == 2
                                || tail.length == 3 && List.of("identity", "service-account").contains(tail[2]),
                                "a principal's prefix is tenants/{tenant}/[identity|service-account]/");
                    }
                }
            }
        }
        String org = rest.substring(0, slash);
        return new Prefix(text, org, all[0], List.of(Arrays.copyOfRange(all, 1, all.length)));
    }

    /** Whether {@code identifier} lies under this prefix, compared segment by segment. */
    public boolean covers(Identifier identifier) {
        List<String> path = identifier.path();
        return org.equals(identifier.org()) && partition.equals(identifier.partition())
                && path.size() > segments.size() && path.subList(0, segments.size()).equals(segments);
    }

    /** The trust domain. */
    public String org() { return org; }
    /** The partition. */
    public String partition() { return partition; }
    /** The segments after the partition. */
    public List<String> segments() { return segments; }

    @Override
    public String toString() { return text; }

    @Override
    public boolean equals(Object other) {
        return other instanceof Prefix prefix && prefix.text.equals(text);
    }

    @Override
    public int hashCode() { return text.hashCode(); }
}
