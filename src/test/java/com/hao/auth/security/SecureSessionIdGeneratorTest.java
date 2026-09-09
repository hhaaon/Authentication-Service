package com.hao.auth.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

public class SecureSessionIdGeneratorTest {
    @Test
    void generate_returnsNonBlankUrlSafeSessionId(){
        //arrange
        SessionIdGenerator sessionIdGenerator =
                new SecureSessionIdGenerator();

        //act
        String newSessionId = sessionIdGenerator.generate();

        //assert
        assertNotNull(newSessionId);
        assertFalse(newSessionId.isBlank());
        assertEquals(43, newSessionId.length());
        assertTrue(newSessionId.matches("[A-Za-z0-9_-]+"));
    }

    @Test
    void generate_calledTwice_returnsDifferentSessionIds() {
        SessionIdGenerator generator =
                new SecureSessionIdGenerator();

        String first = generator.generate();
        String second = generator.generate();

        assertNotEquals(first, second);
    }
}
