package com.hao.auth.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

public class SecureTokenGeneratorTest {
    @Test
    void generate_returnsNonBlankUrlSafeSessionId(){
        //arrange
        SecureTokenGenerator secureTokenGenerator =
                new SecureRandomTokenGenerator();

        //act
        String newSessionId = secureTokenGenerator.generate();

        //assert
        assertNotNull(newSessionId);
        assertFalse(newSessionId.isBlank());
        assertEquals(43, newSessionId.length());
        assertTrue(newSessionId.matches("[A-Za-z0-9_-]+"));
    }

    @Test
    void generate_calledTwice_returnsDifferentSessionIds() {
        SecureTokenGenerator generator =
                new SecureRandomTokenGenerator();

        String first = generator.generate();
        String second = generator.generate();

        assertNotEquals(first, second);
    }
}
