package com.example.securityDemo.jwt;

import java.util.List;

public class LoginResponse {
    private String Username ;
    private String token;
    private List<String> roles;

    public LoginResponse(String username, String token, List<String> roles) {
        Username = username;
        this.token = token;
        this.roles = roles;
    }

    public String getUsername() {
        return Username;
    }

    public void setUsername(String username) {
        Username = username;
    }

    public String getToken() {
        return token;
    }

    public void setToken(String token) {
        this.token = token;
    }

    public List<String> getRoles() {
        return roles;
    }

    public void setRoles(List<String> roles) {
        this.roles = roles;
    }
}
