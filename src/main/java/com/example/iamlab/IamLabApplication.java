package com.example.iamlab;

import com.example.iamlab.config.PingOneProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication
@EnableConfigurationProperties(PingOneProperties.class)
public class IamLabApplication {

    public static void main(String[] args) {
        SpringApplication.run(IamLabApplication.class, args);
    }
}
