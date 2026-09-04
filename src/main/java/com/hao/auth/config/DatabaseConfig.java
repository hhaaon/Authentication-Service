package com.hao.auth.config;

import org.postgresql.ds.PGSimpleDataSource;

import javax.sql.DataSource;

public final class DatabaseConfig {

    private DatabaseConfig() {
    }

    public static DataSource createDataSource(
            String host,
            int port,
            String database,
            String user,
            String password
    ) {

        PGSimpleDataSource dataSource = new PGSimpleDataSource();

        dataSource.setServerNames(new String[]{host});
        dataSource.setPortNumbers(new int[]{port});
        dataSource.setDatabaseName(database);
        dataSource.setUser(user);
        dataSource.setPassword(password);

        return dataSource;
    }
}
