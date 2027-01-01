/*
 * Copyright (c) 2010-2026 Contributors to the openHAB project
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 */
package org.openhab.core.secrets;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Tests for {@link Secret}, {@link SecretShape} and {@link Ciphertext}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class SecretTest {

    @ParameterizedTest
    @CsvSource({ "value, VALUE", "token, VALUE", "value note, VALUE", "username password, LOGIN",
            "username password url, LOGIN", "username password value, LOGIN", "certificate private_key, KEY_PAIR",
            "certificate private_key ca_chain, KEY_PAIR", "certificate ca_chain, FIELDS", "username token, FIELDS" })
    public void theFieldNamesGiveTheShape(String names, SecretShape shape) {
        assertEquals(shape, SecretShape.of(Set.of(names.split(" "))));
    }

    @Test
    public void aSecretWithoutFieldsIsNoValue() {
        assertEquals(SecretShape.FIELDS, SecretShape.of(Set.of()));
        try (Secret secret = new Secret(Map.of())) {
            assertEquals(Optional.empty(), secret.get());
        }
    }

    @Test
    public void everyRequiredFieldMattersForItsShape() {
        for (SecretShape shape : SecretShape.values()) {
            if (!shape.getRequiredFields().isEmpty()) {
                assertEquals(shape, SecretShape.of(shape.getRequiredFields()));
            }
        }
    }

    @Test
    public void readsTheNamedFieldTheValueOrTheOnlyField() {
        try (Secret token = new Secret(Map.of("token", "s3cr3t".toCharArray()));
                Secret value = Secret.of("s3cr3t".toCharArray());
                Secret withNote = new Secret(Map.of("value", "s3cr3t".toCharArray(), "note", new char[1]))) {
            assertEquals("s3cr3t", text(token.get()));
            assertEquals("s3cr3t", text(value.get()));
            assertEquals("s3cr3t", text(withNote.get()));
        }
        try (Secret login = Secret.ofLogin("iot".toCharArray(), "s3cr3t".toCharArray())) {
            assertEquals("iot", text(login.get("username")));
            assertEquals("s3cr3t", text(login.get("password")));
            assertEquals(Optional.empty(), login.get());
            assertEquals(Optional.empty(), login.get("value"));
        }
    }

    private static String text(Optional<char[]> value) {
        return new String(value.orElseThrow());
    }

    @Test
    public void closeOverwritesTheValuesButNotACopy() {
        char[] value = "s3cr3t".toCharArray();
        Secret secret = Secret.of(value);
        char[] copy = secret.get().orElseThrow();

        secret.close();

        assertArrayEquals(new char[6], value);
        assertEquals("s3cr3t", new String(copy));
        assertThrows(IllegalStateException.class, secret::get);
        assertThrows(IllegalStateException.class, () -> secret.get("value"));
        assertEquals(Set.of("value"), secret.getFieldNames());
        assertEquals(SecretShape.VALUE, secret.getShape());
    }

    @Test
    public void textNamesTheFieldsButNotTheValues() {
        try (Secret login = Secret.ofLogin("iot".toCharArray(), "s3cr3t".toCharArray())) {
            assertEquals("Secret[shape=LOGIN, fields=[password, username]]", login.toString());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { "", "a}b", "a${b" })
    public void aCiphertextMustFitIntoAReference(String text) {
        assertThrows(IllegalArgumentException.class, () -> new Ciphertext(text));
    }

    @Test
    public void aCiphertextIsShortenedInALog() {
        assertEquals("vault:v1...", new Ciphertext("vault:v1:AbCdEf").toString());
        assertEquals("short", new Ciphertext("short").toString());
    }

    @Test
    void aLeaseDoesNotChangeTheShape() {
        SecretLease lease = new SecretLease("id", Duration.ofMinutes(1), true);
        try (Secret secret = new Secret(Map.of("username", "iot".toCharArray(), "password", "s3cr3t".toCharArray()),
                lease); Secret plain = Secret.of("s3cr3t".toCharArray())) {
            assertEquals(SecretShape.LOGIN, secret.getShape());
            assertEquals(Optional.of(lease), secret.getLease());
            assertEquals(Optional.empty(), plain.getLease());
        }
    }

    @Test
    void anInvalidLeaseIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> new SecretLease("id", Duration.ofSeconds(-1), false));
        assertThrows(IllegalArgumentException.class, () -> new SecretLease("", Duration.ofSeconds(1), true));
    }
}
