// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.time.Instant;
import java.util.Objects;

/**
 * A token a {@link Credential} gives for one {@link TokenRequest}: the access token, the scheme it is
 * sent with, when it expires, and the confirmation it is bound to, the {@code cnf.jkt} or
 * {@code cnf.x5t#S256} it carries. The client sends it only when it is bound as asked. {@code toString}
 * never prints the token.
 *
 * @param value the access token
 * @param type {@link Type#DPOP} for a token bound to a proof key, {@link Type#BEARER} for one bound to a certificate
 * @param expiresAt when it expires
 * @param bound the thumbprint its {@code cnf} names: the proof key's {@code jkt}, or the certificate's {@code x5t#S256}
 */
public record Token(String value, Type type, Instant expiresAt, String bound) {
    /** The scheme a token is sent with, its {@code token_type}. */
    public enum Type {
        /** {@code authorization: DPoP} with a {@code dpop} proof, toward a TLS listener. */
        DPOP("DPoP"),
        /** {@code authorization: Bearer} beside the certificate it is bound to, toward an mTLS listener. */
        BEARER("Bearer");

        private final String scheme;

        Type(String scheme) {
            this.scheme = scheme;
        }

        /** The scheme as the {@code authorization} header and {@code token_type} write it. */
        public String scheme() {
            return scheme;
        }
    }

    public Token {
        Objects.requireNonNull(value, "value");
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(expiresAt, "expiresAt");
        Objects.requireNonNull(bound, "bound");
    }

    @Override
    public String toString() {
        return "Token[" + type.scheme() + ", expires " + expiresAt + "]";
    }
}
