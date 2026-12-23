// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.util.Objects;

/**
 * What a client asks its {@link Credential} for: a token for {@code resource}, the data plane's
 * identifier, bound as the listener's profile, learnt from the handshake, asks; {@code endpoint} is the
 * Authority Plane's token endpoint, which the SDK gives, for a credential that exchanges there.
 *
 * @param resource the data plane's identifier, the token's {@code aud}
 * @param binding how the token is bound to the caller's key
 * @param endpoint the token endpoint of the Authority Plane the Platform Plane names
 */
public record TokenRequest(String resource, Binding binding, TokenEndpoint endpoint) {
    /** How a token is bound to its caller's key: exactly one confirmation, never both, never none. */
    public enum Binding {
        /**
         * {@code cnf.x5t#S256} of the certificate shown, toward a listener that asks for it (mTLS): sent
         * as {@code Bearer} beside the certificate on the connection.
         */
        CERTIFICATE,
        /**
         * {@code cnf.jkt} of {@link Credential#proofKey()}, toward a TLS listener: sent as {@code DPoP} with
         * a proof of that key.
         */
        DPOP
    }

    public TokenRequest {
        Objects.requireNonNull(resource, "resource");
        Objects.requireNonNull(binding, "binding");
        Objects.requireNonNull(endpoint, "endpoint");
    }
}
