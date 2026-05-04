package com.example;

// Sample Java application using Gradle
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.GetMapping;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.io.FileUtils;
import com.google.common.collect.ImmutableList;
import okhttp3.OkHttpClient;
import org.hibernate.Session;
import org.postgresql.Driver;

@SpringBootApplication
public class Main {

    private static final Logger logger = LogManager.getLogger(Main.class);

    public static void main(String[] args) {
        logger.info("Starting Gradle based application");
        System.out.println("Sample Java application with build.gradle");
    }
}