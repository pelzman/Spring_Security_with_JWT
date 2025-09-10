package com.example.securityDemo.jwt;


import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.security.Key;
import java.util.Date;



@Component
public class JwtUtils {

    @Value("${spring.app.jwtExpirationMs}")
    private long jwtExpirationMs;

    @Value("${spring.app.jwtSecret}")
    private String jwtSecret;
    private  static  final Logger logger = (Logger) LoggerFactory.getLogger(JwtUtils.class);
    //Getting jwt from the header
    public String getJwtFromHeader(HttpServletRequest request) {
        String bearerToken = request.getHeader("Authorization") ;
        logger.debug("Authorization header : {}" , bearerToken);
        if(bearerToken != null && bearerToken.startsWith("Bearer")){
            return bearerToken.substring(7);
        }
        return null;
    }
    //Generating Token from username
    public String generateJwtTokenFromUsername(UserDetails userDetails){
        String userName = userDetails.getUsername();
        return Jwts.builder()
                .setSubject(userName)
                .setIssuedAt(new Date())
                .setExpiration(new Date( new Date().getTime() +  jwtExpirationMs))
                .signWith(key())
                .compact();

    }

    // Getting username from jwt Token
    public String getUsernameFromJwtToken(String token){
        return Jwts.parserBuilder()
                .setSigningKey(key())
                .build()
                .parseClaimsJws(token)
                .getBody()
                .getSubject();

    }
    // Generate Signing key

    public Key key(){

        return Keys.hmacShaKeyFor(
                Decoders.BASE64.decode(jwtSecret)
        );
    }
    // Validate jwt Token

    public boolean validateJwtToken(String authToken){
        try {
            System.out.println("validate");
            Jwts.parserBuilder()
                    .setSigningKey((SecretKey) key())
                    .build()
                    .parseClaimsJws(authToken);
            return true;
        }
        catch(MalformedJwtException  e){
            logger.error( "Invalid JWT token : {}", e.getMessage());
        } catch (ExpiredJwtException e){
            logger.error( "JWT token has expired: {}", e.getMessage());
        } catch (UnsupportedJwtException e) {
            logger.error( "JWT token not supported : {}", e.getMessage());
        }
        catch (IllegalArgumentException e){
            logger.error( "JWT claim string is empty: {}", e.getMessage());
        }

        return false;
    }
}


//
//@Component
//public class JwtUtils {
//   //flow
//    //get JWT From Header
//    @Value("${spring.app.jwtExpirationMs}")
//    private int jwtExpirationMs;
//    @Value("${spring.app.jwtSecret}")
//      private String jwtSecret;
//      public static Logger logger = LoggerFactory.getLogger(JwtUtils.class);
//    public String getJwtFromHeader(HttpServletRequest request){
//      String bearerToken   = request.getHeader("Authorization") ;
//      logger.debug("getJwtFromHeader bearerToken : {}", bearerToken);
//      if(bearerToken !=null && bearerToken.startsWith("bearer")) {
//        return bearerToken.substring(7);
//      }
//      return null;
//    }
//    //generate Token from username
//    public String generateTokenFromUsername(UserDetails userDetails){
//
//        String username = userDetails.getUsername();
//        System.out.println( "here is username : " + username);
//       return  Jwts.builder()
//                .setSubject(username)
//                .setIssuedAt(new Date())
//                .setExpiration(new Date(new Date().getTime() + jwtExpirationMs))
//               .signWith(key())
//                .compact();
//    }
//     // get username from the Token
//    public String getUserNameFromToken(String token){
//        return Jwts.parserBuilder()
//                .setSigningKey(key())
//                .build()
//                .parseClaimsJwt(token)
//                .getBody()
//                .getSubject();
//
//
//
//    }
//    // sign the key
//
//    public Key key(){
//        return Keys.hmacShaKeyFor(
//                Decoders.BASE64.decode(jwtSecret)
//        );
//    }
//    // validate the Token
//    public boolean validateToken(String authToken){
//        try {
//
//                Jwts.parserBuilder()
//                        .setSigningKey((SecretKey) key())
//                        .build()
//                        .parseClaimsJwt(authToken);
//
//                 return true;
//
//
//        }catch(MalformedJwtException e){
//              logger.error("Invalid JWT token : {}" , e.getMessage()) ;
//        }catch(ExpiredJwtException e){
//            logger.error("JWT token is expired : {}", e.getMessage()) ;
//        }catch(UnsupportedJwtException e) {
//            logger.error(" JWT token unsupported : {}", e.getMessage());
//        }catch(IllegalArgumentException e){
//            logger.error("JWT token is empty : {}" , e.getMessage()) ;
//        }
//
//
//        return false;
//    }
//
//}













