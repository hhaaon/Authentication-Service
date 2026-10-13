package com.hao.auth.support;

import com.hao.auth.config.DatabaseConfig;
import org.testcontainers.postgresql.PostgreSQLContainer;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

public abstract class PostgresIntegrationTestSupport {

    protected static final PostgreSQLContainer POSTGRES;

    static {
        POSTGRES =
                new PostgreSQLContainer("postgres:17-alpine")
                        .withDatabaseName(
                                "authentication_service_test"
                        )
                        .withUsername(
                                "test_user"
                        )
                        .withPassword(
                                "test_password"
                        )
                        .withInitScript(
                                "schema.sql"
                        );

        POSTGRES.start();
    }

    protected DataSource createDataSource() {
        return DatabaseConfig.createDataSource(
                POSTGRES.getHost(),
                POSTGRES.getMappedPort(5432),
                POSTGRES.getDatabaseName(),
                POSTGRES.getUsername(),
                POSTGRES.getPassword()
        );
    }

    protected void resetDatabase(
            DataSource dataSource
    ) throws SQLException {

        String sql = """
                TRUNCATE TABLE
                    sessions,
                    users
                RESTART IDENTITY CASCADE;
                """;

        try (
                Connection connection =
                        dataSource.getConnection();

                Statement statement =
                        connection.createStatement()
        ) {
            statement.execute(sql);
        }
    }
}