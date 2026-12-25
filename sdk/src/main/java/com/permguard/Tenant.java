// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

/**
 * Who a resource is of: always the fourth segment of a Permguard ID, the value after {@code tenants/} in
 * a reference and after {@code tenant/} in a selector. {@link #PLATFORM} is the installation's own
 * tenant; any other is an Account ID, exactly 16 decimal digits, the first not {@code 0}. Which tenants
 * exist is the Authority Plane's, never the parser's.
 */
public final class Tenant {
    /** The installation's own tenant, {@code platform}. */
    public static final Tenant PLATFORM = new Tenant("platform");

    private final String text;

    private Tenant(String text) {
        this.text = text;
    }

    /** The tenant {@code text} names, refused {@code invalid_argument} unless it is {@code platform} or an Account ID. */
    public static Tenant parse(String text) {
        Tenant tenant = text == null ? null : of(text);
        if (tenant == null) throw Grammar.refused("a tenant", String.valueOf(text), Reason.TENANT);
        return tenant;
    }

    /** The tenant {@code text} names, or {@code null}. */
    static Tenant of(String text) {
        if (text.equals(PLATFORM.text)) return PLATFORM;
        return isAccountId(text) ? new Tenant(text) : null;
    }

    /** An Account ID: exactly 16 ASCII decimal digits, the first not {@code 0}. */
    private static boolean isAccountId(String text) {
        return text.length() == 16 && text.charAt(0) != '0' && text.chars().allMatch(c -> c >= '0' && c <= '9');
    }

    /** Whether this is {@code platform}. */
    public boolean isPlatform() { return this == PLATFORM; }

    /** The Account ID, {@code null} for {@code platform}. */
    public String accountId() { return isPlatform() ? null : text; }

    @Override
    public String toString() { return text; }

    @Override
    public boolean equals(Object other) {
        return other instanceof Tenant tenant && tenant.text.equals(text);
    }

    @Override
    public int hashCode() { return text.hashCode(); }
}
