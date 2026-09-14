package com.hao.auth.service;

public interface SessionAuthenticator {

    AuthenticatedSession authenticate(String rawSessionId);
}