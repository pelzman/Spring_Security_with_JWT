package com.example.securityDemo;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import com.example.securityDemo.jwt.JwtUtils;
import com.example.securityDemo.jwt.LoginRequest;
import com.example.securityDemo.jwt.LoginResponse;

import java.util.HashMap;
import java.util.List;
import java.util.Map;



@RestController
public class SecurityController {

@Autowired
    private AuthenticationManager authenticationManager;
   @Autowired
    private JwtUtils jwtUtils;

    @PreAuthorize("hasRole('USER')")
   @GetMapping("/hello")
  public String sayHello(){
      return "Hello";
  }

    @PreAuthorize("hasRole('USER')")
    @GetMapping("/user")

    public String userEndpoint(){
        return "Hello User" ;
    }

    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/admin")
    public String adminEndpoint(){
        return "Hello  Admin" ;
    }

    @PostMapping("/signIn")
    public ResponseEntity<?> signIn(@RequestBody LoginRequest loginRequest){
         Authentication authentication;


        try {


            authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            loginRequest.getUsername(), loginRequest.getPassword()
                    )
            );


        }
        catch(AuthenticationException e){
            Map<String,Object> map = new HashMap<>();
            map.put("status", false);
            map.put("message", "Bad Credentials");
             return new  ResponseEntity<Object>(map, HttpStatus.UNAUTHORIZED);
        }

        SecurityContextHolder.getContext().setAuthentication(authentication);

        //generate the token for the response
        UserDetails userDetails = (UserDetails) authentication.getPrincipal();

        String token = jwtUtils.generateJwtTokenFromUsername(userDetails);
        Map<String,Object> map = new HashMap<>();

        List<String> roles = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority).toList();

        LoginResponse loginResponse = new LoginResponse(
                userDetails.getUsername(), token, roles
        );

        return  new ResponseEntity<>(loginResponse, HttpStatus.OK);
    }

}
