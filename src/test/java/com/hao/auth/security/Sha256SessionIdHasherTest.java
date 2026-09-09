package com.hao.auth.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

public class Sha256SessionIdHasherTest {

    @Test
    void hash_sameSessionId_returnsSame64CharacterHash(){
        //arrange
        SessionIdHasher hasher = new Sha256SessionIdHasher();
        String rawSessionId = "test-session-id";

        //act
        String first = hasher.hash(rawSessionId);
        String second = hasher.hash(rawSessionId);

        //assert
        assertEquals(first, second);
        assertEquals(64, first.length());
        assertNotEquals(rawSessionId, first);
    }

}
