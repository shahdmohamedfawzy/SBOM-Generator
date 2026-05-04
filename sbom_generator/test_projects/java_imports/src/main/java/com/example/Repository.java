package com.example;

// Database layer imports

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.repository.CrudRepository;
import org.hibernate.Session;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.postgresql.Driver;
import com.zaxxer.hikari.HikariDataSource;
import com.zaxxer.hikari.HikariConfig;
import org.flywaydb.core.Flyway;
import liquibase.Liquibase;

public class Repository {

    public void connect() {
        System.out.println("Connecting to database");
    }
}