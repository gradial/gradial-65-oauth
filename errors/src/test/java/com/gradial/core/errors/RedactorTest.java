package com.gradial.core.errors;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RedactorTest {
    /** Every line carries the marker s3cr3tXYZ inside something that must not be stored. */
    @ParameterizedTest
    @ValueSource(strings = {
        "Authorization: Bearer s3cr3tXYZ", "headers {authorization=Basic czNjcjN0s3cr3tXYZ==}", "Bearer s3cr3tXYZ",
        "GradialOBO s3cr3tXYZ", "Cookie: a=b; login-token=s3cr3tXYZ; c=d", "Set-Cookie: x=s3cr3tXYZ; HttpOnly",
        "password=s3cr3tXYZ", "Password: two words s3cr3tXYZ", "{\"password\":\"a s3cr3tXYZ\"}", "{\\\"clientSecret\\\":\\\"s3cr3tXYZ\\\"}",
        "<password>s3cr3tXYZ</password>", "password s3cr3tXYZ was wrong", "the token is s3cr3tXYZ", "access_token='a s3cr3tXYZ'",
        "api-key = s3cr3tXYZ", "GET /content/a.html?x=s3cr3tXYZ HTTP/1.1", "query a=1&b=s3cr3tXYZ", "query a=s3cr3tXYZ&b=1",
        "https://user:s3cr3tXYZ@host/path", "https://user:p/a:s3cr3tXYZ@host", "jwt eyJhbGciOiJI.s3cr3tXYZ.abc",
        "no access for oauth-s3cr3tXYZ7RV2XU-r2-ICaAh.9JCdhJiOikHd", "-----BEGIN PRIVATE KEY-----\ns3cr3tXYZ\n-----END PRIVATE KEY-----",
        "sid 0123456789abcdef0123s3cr3tXYZ456789abcdef", "j_username=admin&j_password=s3cr3tXYZ", "JSESSIONID=s3cr3tXYZ",
        "pass​word=s3cr3tXYZ", "xoxb-1234567890-s3cr3tXYZ"})
    void removes(String line) {
        assertFalse(Redactor.redact(line, 1000).contains("s3cr3tXYZ"), Redactor.redact(line, 1000));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "OakConstraint0021: /content/we-retail/us/en[[cq:Page]]: Mandatory property jcr:primaryType not found in a new node",
        "javax.jcr.lock.LockException: Node /content/we-retail/us/en/jcr:content is locked by jane",
        "OakAccess0000: Access denied", "AuthorizationException: user may not edit /content/dam/a",
        "No property definition found for name cq:template on node type dam:AssetContent",
        "com.day.cq.workflow.WorkflowException: Process implementation not found: com.acme.Missing"})
    void keepsTheCause(String line) {
        assertEquals(line, Redactor.redact(line, 1000));
    }

    @Test
    void aCutNeverLeavesHalfASecret() {
        for (int pad = 900; pad < 1010; pad++) {
            String line = new String(new char[pad]).replace('\0', 'a') + " https://user:s3cr3tXYZ@host/path tail";
            assertFalse(Redactor.redact(line, 1000).contains("s3c"));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"a", "a.", "a=", "token", "eyJaaaaaa.", "password ", "?", "://", "oauth-", "-", "1", "\"'", "a=&"})
    void hostileTextIsCheap(String unit) {
        StringBuilder text = new StringBuilder();
        while (text.length() < 1000) text.append(unit);
        for (int i = 0; i < 200; i++) Redactor.redact(text.toString(), 1000);
        long start = System.nanoTime();
        for (int i = 0; i < 20; i++) Redactor.redact(text.toString(), 1000);
        long micros = (System.nanoTime() - start) / 20_000;
        assertTrue(micros < 5000, unit + " took " + micros + " us");
        System.out.println("redact 1000 chars of '" + unit + "': " + micros + " us");
    }
}
