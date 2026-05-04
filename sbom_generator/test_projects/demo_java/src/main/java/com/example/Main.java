package com.example;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.postgresql.Driver;
import org.hibernate.Session;
import com.google.common.collect.ImmutableList;

/**
 * Demo Java Spring Boot Application
 * Realistic REST API for SBOM generation demo
 */
@SpringBootApplication
@RestController
public class Main {

    private static final Logger logger = LogManager.getLogger(Main.class);

    public static void main(String[] args) {
        logger.info("Starting Demo Java Application");
        SpringApplication.run(Main.class, args);
    }

    @GetMapping("/health")
    public String health() {
        return "{\"status\": \"ok\"}";
    }
}