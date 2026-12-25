// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

/**
 * Why a text is not the canonical form it was read as: a Permguard ID, a prefix, a reference, a name
 * or a SPIFFE ID. Every such refusal is {@link Refusal#INVALID_ARGUMENT}; {@link #token()} is the
 * stable token the shared vectors write beside it, the one Permguard's crate {@code permguard-id}
 * names it by.
 */
public enum Reason {
    TOO_LONG("too_long", "it is longer than 2048 bytes"),
    SCHEME("scheme", "it starts with `permguard://`, in lower case"),
    SPIFFE_SCHEME("spiffe_scheme", "it starts with `spiffe://`, in lower case"),
    ENCODED("encoded", "percent-encoding is refused, never decoded"),
    WILDCARD("wildcard", "`*` is refused everywhere: nothing holds a wildcard"),
    QUERY_OR_FRAGMENT("query_or_fragment", "a query or a fragment is refused"),
    ORG("org", "the org is a DNS name in lower-case ASCII, with no port, no user and no trailing dot"),
    EMPTY_SEGMENT("empty_segment", "an empty segment is refused"),
    TRAILING_SLASH("trailing_slash", "it never ends with `/`: a prefix does"),
    MISSING_SLASH("missing_slash", "a prefix ends with `/`: without it an entry is one identifier"),
    SEGMENT("segment", "a region is `[a-z0-9-]`, 1 to 63 characters, not starting with `-`"),
    PARTITION("partition", "the partition is `global` or a UUID in lower case with hyphens"),
    TENANT("tenant", "a tenant, the fourth segment and the one after `tenants/`, is `platform` or an Account ID, "
            + "exactly 16 decimal digits, the first not `0`"),
    NO_TENANT("no_tenant", "the fourth segment is the tenant, `platform` or an Account ID, and the kind the fifth: "
            + "`…/{region}/{kind}` is the form before Permguard IDs, now `…/{region}/platform/{kind}`, and an "
            + "application or a principal is an object of an identity pool, "
            + "`…/{region}/platform/identity-pool/default/{object-kind}/{id}`"),
    KIND("kind", "the fifth segment is a kind: platform-plane, authority-plane, audit-plane, inventory-plane, "
            + "control-plane, data-plane, host, infrastructure-host, identity-pool or tenant-plane"),
    PLATFORM_KIND("platform_kind", "the Platform, Authority, Audit, Inventory and Tenant Plane and the Hosts are the "
            + "tenant `platform`'s: only a Control Plane, a Data Plane and an identity pool are of an Account ID"),
    POOL_REQUIRED("pool_required", "an identity pool always has its pool, `default` in Community"),
    OBJECT_KIND("object_kind", "an object kind is identity, workload, application, identity-source, group, role, "
            + "permission, service-catalog, ai-gateway, model, mcp-gateway, mcp-server or tool"),
    OBJECT_ID_REQUIRED("object_id_required", "an object kind is always followed by its id"),
    OBJECT_OUTSIDE_POOL("object_outside_pool", "an object kind follows only `identity-pool/{pool}`"),
    HOST_NAME("host_name", "a Host's name is its host_id, a UUID v7 in lower case"),
    NAME_REQUIRED("name_required", "a Control, Data, Audit or Inventory Plane and a Host, federated or not, "
            + "always have a name"),
    NAME_REFUSED("name_refused", "the Platform, Authority and Tenant Plane are one per partition and take no name"),
    NAME("name", "a name, a pool or an id is a UUID v7, or a chosen name: `[a-z0-9]`, then `[a-z0-9-]`, "
            + "1 to 63 characters, ending with a letter or a digit"),
    NAME_UUID("name_uuid", "a name shaped as a UUID is a UUID v7 in lower case: version 7, the RFC variant"),
    TENANTS_NAME("tenants_name", "`tenants` is never a name: it opens what a Plane holds of a tenant"),
    COVERS_NOTHING("covers_nothing", "no identifier lies below it"),
    NOT_A_PLANE("not_a_plane", "a reference starts with the identifier of an Authority, Audit, Inventory, "
            + "Control or Data Plane"),
    PROFILE_REQUIRED("profile_required", "a zone follows the resource profile, `profile/native`"),
    PROFILE_OTHER("profile_other", "the resource profile is `native`, and nothing else"),
    PROFILE_NOT_HERE("profile_not_here", "only a Control or Data Plane takes a resource profile"),
    CATALOG_NAME("catalog_name", "a zone or a ledger is a catalog name or an id, a UUID in lower case with hyphens"),
    REF_NAME("ref_name", "a ref is `/`-separated segments of `a-z 0-9 - _`, each starting with a letter and "
            + "ending with a letter or a digit"),
    SHAPE("shape", "its segments are not one of the forms it takes");

    private final String token;
    private final String sentence;

    Reason(String token, String sentence) {
        this.token = token;
        this.sentence = sentence;
    }

    /** The stable token of the reason, such as {@code no_tenant}. */
    public String token() { return token; }

    /** What the canonical form asks, in a sentence. */
    public String sentence() { return sentence; }

    @Override
    public String toString() { return token; }
}
