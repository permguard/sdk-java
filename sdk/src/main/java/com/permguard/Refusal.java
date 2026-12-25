// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import io.grpc.Status;

/** A structured PDP failure. A deny is a successful response, not a refusal. */
public final class Refusal extends RuntimeException {
    /**
     * The class of a call that failed in the client, the same on HTTP and gRPC and in every
     * Permguard SDK: {@link #TIMEOUT} when the call's timeout passed, {@link #CONNECT_FAILED}
     * when the server could not be reached. A caller's own interruption or cancellation is not a
     * refusal.
     */
    public static final String UNAVAILABLE = "unavailable";
    /** The code of a call whose timeout passed in the client. */
    public static final String TIMEOUT = "timeout";
    /** The code of a call whose server could not be reached ({@code client.CONNECT_FAILED}). */
    public static final String CONNECT_FAILED = "connect_failed";
    /** The class of a server that is reached but is not the Plane the client named. */
    public static final String CONFLICT = "conflict";
    /**
     * The code of a server that is reached but is not the Plane the client named: its certificate
     * does not name the {@code resource} as its URI SAN ({@code expectIdentifier}).
     */
    public static final String IDENTITY_MISMATCH = "identity_mismatch";
    /**
     * The code of an answer that does not read as the contract's: the data plane's, the Platform
     * Plane's document or the Authority Plane's token answer ({@code client.MALFORMED_RESPONSE}).
     */
    public static final String MALFORMED_RESPONSE = "malformed_response";
    /** An identifier, a prefix, a reference or a resource that is not in its canonical form. */
    public static final String INVALID_ARGUMENT = "invalid_argument";
    /** A selector that is not in its canonical form, the native resource profile included. */
    public static final String INVALID_SELECTOR = "invalid_selector";
    /** A client configured in a way it cannot work: no credential, two, a missing setting. */
    public static final String USAGE = "usage";
    /** A credential without a certificate toward a listener that asks for one. */
    public static final String TLS_CLIENT_CERTIFICATE_REQUIRED = "tls_client_certificate_required";
    /** No token the client may send: a certificate or a token given expired, or a token that is not the one asked. */
    public static final String UNAUTHENTICATED = "unauthenticated";
    /** A listener's or a token endpoint's refusal of a proof without its current nonce. */
    public static final String USE_DPOP_NONCE = "use_dpop_nonce";
    /** A token endpoint's refusal of a request whose DPoP proof is missing or not valid, as a JWT's without one. */
    public static final String INVALID_DPOP_PROOF = "invalid_dpop_proof";

    private final String errorClass;
    private final String code;
    private final Integer httpStatus;
    private final Status.Code grpcCode;
    private final Reason reason;

    Refusal(
            String errorClass,
            String code,
            String message,
            Integer httpStatus,
            Status.Code grpcCode,
            Throwable cause) {
        this(errorClass, code, message, httpStatus, grpcCode, cause, null);
    }

    Refusal(
            String errorClass,
            String code,
            String message,
            Integer httpStatus,
            Status.Code grpcCode,
            Throwable cause,
            Reason reason) {
        super(code == null || code.isEmpty() ? message : code + ": " + message, cause);
        this.errorClass = errorClass;
        this.code = code;
        this.httpStatus = httpStatus;
        this.grpcCode = grpcCode;
        this.reason = reason;
    }

    static Refusal timeout(Throwable cause) {
        return timeout("the data plane", cause);
    }

    /** {@code what}, the data plane, the Platform Plane or the Authority Plane, did not answer in time. */
    static Refusal timeout(String what, Throwable cause) {
        Status.Code grpc = cause instanceof io.grpc.StatusRuntimeException held ? held.getStatus().getCode() : null;
        return new Refusal(UNAVAILABLE, TIMEOUT, what + " did not answer within the call's timeout",
                null, grpc, cause);
    }

    /** An answer that does not read as the contract's: class {@code unavailable}. */
    static Refusal malformed(String message, Throwable cause) {
        return new Refusal(UNAVAILABLE, MALFORMED_RESPONSE, message, null, null, cause);
    }

    /** A client that cannot work as configured, refused before anything is sent. */
    static Refusal usage(String message) {
        return new Refusal("validation", USAGE, message, null, null, null);
    }

    /** No token the client may send. */
    static Refusal unauthenticated(String message) {
        return new Refusal("authorization", UNAUTHENTICATED, message, null, null, null);
    }

    static Refusal connectFailed(Throwable cause) {
        return connectFailed("the data plane", cause);
    }

    /**
     * {@code what}, the data plane, the Platform Plane or the Authority Plane, could not be
     * reached; or it was, and its certificate is not the identifier expected, which is a server
     * reached that is not the Plane named ({@link #IDENTITY_MISMATCH}).
     */
    static Refusal connectFailed(String what, Throwable cause) {
        Status.Code grpc = cause instanceof io.grpc.StatusRuntimeException held ? held.getStatus().getCode() : null;
        for (Throwable reason = cause; reason != null; reason = reason.getCause()) {
            if (reason instanceof Tls.IdentityMismatch mismatch) {
                return new Refusal(CONFLICT, IDENTITY_MISMATCH, mismatch.getMessage(), null, grpc, cause);
            }
        }
        String reason = cause.getMessage() != null ? cause.getMessage() : cause.getClass().getSimpleName();
        return new Refusal(UNAVAILABLE, CONNECT_FAILED, what + " could not be reached: " + reason,
                null, grpc, cause);
    }

    public String errorClass() { return errorClass; }
    public String code() { return code; }
    public Integer httpStatus() { return httpStatus; }
    public Status.Code grpcCode() { return grpcCode; }
    /**
     * Why a text is not the canonical form it was read as, for a refusal of a Permguard ID, a prefix, a
     * reference, a name, a tenant or a SPIFFE ID; {@code null} for any other refusal.
     */
    public Reason reason() { return reason; }
}
