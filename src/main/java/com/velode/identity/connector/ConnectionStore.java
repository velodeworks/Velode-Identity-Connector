package com.velode.identity.connector;

import java.util.Optional;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Keeps the connector's own connection where every replica of the application can read it.
 */
public interface ConnectionStore {

    Optional<String> load();

    /** Stores the first value only; returns false when another replica already stored one. */
    boolean create(String value);

    /** Atomically replaces the expected value; returns false if the stored value is absent or has changed. */
    boolean compareAndSet(String expected, String updated);

    /**
     * One row per connection in a table the connector creates in the application's database.
     */
    final class Jdbc implements ConnectionStore {

        private final JdbcTemplate jdbc;
        private final String id;

        public Jdbc(JdbcTemplate jdbc, String id) {
            this(jdbc, id, null);
        }

        /**
         * @param formerId the row a connector before 0.10 kept this connection in, named after Identity's address.
         *     Its connection is copied once, so that the application stays connected when that address changes, and
         *     the row is left for replicas that still run the earlier connector.
         */
        public Jdbc(JdbcTemplate jdbc, String id, String formerId) {
            this.jdbc = jdbc;
            this.id = id;
            jdbc.execute("""
                CREATE TABLE IF NOT EXISTS velode_identity_connection (
                    id VARCHAR(64) NOT NULL PRIMARY KEY,
                    connection VARCHAR(512) NOT NULL
                )
                """);
            if (formerId != null && !formerId.equals(id) && load().isEmpty()) {
                try {
                    jdbc.update("""
                        INSERT INTO velode_identity_connection (id, connection)
                        SELECT ?, connection FROM velode_identity_connection WHERE id = ?
                        """, id, formerId);
                } catch (DuplicateKeyException exception) {
                    // Another replica copied it first.
                }
            }
        }

        @Override
        public Optional<String> load() {
            return jdbc.queryForList("SELECT connection FROM velode_identity_connection WHERE id = ?", String.class, id)
                .stream().findFirst();
        }

        @Override
        public boolean create(String value) {
            try {
                jdbc.update("INSERT INTO velode_identity_connection (id, connection) VALUES (?, ?)", id, value);
                return true;
            } catch (DuplicateKeyException exception) {
                return false;
            }
        }

        @Override
        public boolean compareAndSet(String expected, String updated) {
            return jdbc.update(
                "UPDATE velode_identity_connection SET connection = ? WHERE id = ? AND connection = ?",
                updated, id, expected) == 1;
        }
    }

}
