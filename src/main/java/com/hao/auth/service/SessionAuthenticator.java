package com.hao.auth.service;

public interface SessionAuthenticator {

    long authenticate(String rawSessionId);
}