// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

/**
 * The {@code {name}} of an instance, the {@code {pool}} of an identity pool or the {@code {id}} of a
 * pool's object, in one of two forms, read the same in every edition:
 *
 * <ul>
 *   <li>a <b>UUID v7</b> in its one spelling: lower-case hexadecimal, 8-4-4-4-12, version 7, the RFC
 *       variant; what a server generates when nobody names the resource;</li>
 *   <li>a <b>chosen name</b>: {@code [a-z0-9]}, then {@code [a-z0-9-]}, 1 to 63 characters, ending with
 *       a letter or a digit, never shaped as a UUID.</li>
 * </ul>
 *
 * {@code tenants} is never a name. A name is made by the server that creates its resource, never by a
 * client: this SDK reads names and generates none.
 */
public final class Name {
    private static final int LONGEST = 63;

    private final String text;

    private Name(String text) {
        this.text = text;
    }

    /** The name {@code text} is, refused {@code invalid_argument} unless it is in one of its two forms. */
    public static Name parse(String text) {
        try {
            return read(text);
        } catch (Grammar.Invalid invalid) {
            throw Grammar.refused("a name", String.valueOf(text), invalid.reason);
        }
    }

    /** The name {@code text} is, or {@link Grammar.Invalid} with why it is none. */
    static Name read(String text) {
        Grammar.check(text != null, Reason.NAME);
        Grammar.check(Grammar.bytes(text) <= PermguardId.MAX_BYTES, Reason.TOO_LONG);
        Grammar.check(!text.equals(Grammar.TENANTS), Reason.TENANTS_NAME);
        if (Grammar.uuidShaped(text)) {
            Grammar.check(Grammar.isUuidV7(text), Reason.NAME_UUID);
            return new Name(text);
        }
        boolean chosen = !text.isEmpty() && text.length() <= LONGEST
                && text.chars().allMatch(c -> (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')
                && !text.startsWith("-") && !text.endsWith("-");
        Grammar.check(chosen, Reason.NAME);
        return new Name(text);
    }

    /** Whether the name is a UUID v7, rather than a chosen name. */
    public boolean isUuid() {
        return Grammar.uuidShaped(text);
    }

    @Override
    public String toString() { return text; }

    @Override
    public boolean equals(Object other) {
        return other instanceof Name name && name.text.equals(text);
    }

    @Override
    public int hashCode() { return text.hashCode(); }
}
