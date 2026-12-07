package com.velode.identity.connector;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The connection kept in the application's database is found again under its new name: the row an earlier connector
 * wrote is copied once and left where it was. The database is replaced by a stand-in that keeps the table's rows and
 * understands only the statements the store sends.
 */
class ConnectionStoreTest {

    private static final String ID = "1f68bfbcc24089b6e9fbb469550fddd2";
    private static final String FORMER_ID = "c196d75f6d18da1c5b799ea51c59c3e6";
    private static final String CONNECTION = "key||lista|1791799200";

    private final Table table = new Table();

    @Test
    void should_CopyTheConnectionOfAnEarlierConnector_when_NoneIsStoredUnderTheNewName() {
        table.rows.put(FORMER_ID, CONNECTION);

        ConnectionStore store = new ConnectionStore.Jdbc(table, ID, FORMER_ID);

        assertThat(store.load()).contains(CONNECTION);
        // The earlier row stays for replicas that still run the earlier connector.
        assertThat(table.rows).containsOnly(Map.entry(FORMER_ID, CONNECTION), Map.entry(ID, CONNECTION));
        assertThat(table.statements.getFirst()).startsWith("CREATE TABLE IF NOT EXISTS velode_identity_connection");
        assertThat(table.copies).isOne();
    }

    /** From then on the two rows go their own way: a restart does not bring the earlier one back. */
    @Test
    void should_CopyTheEarlierConnectionOnlyOnce() {
        table.rows.put(FORMER_ID, CONNECTION);
        ConnectionStore store = new ConnectionStore.Jdbc(table, ID, FORMER_ID);
        assertThat(store.compareAndSet(CONNECTION, "rotated")).isTrue();
        table.rows.put(FORMER_ID, "rotated-by-an-earlier-replica");

        ConnectionStore restarted = new ConnectionStore.Jdbc(table, ID, FORMER_ID);

        assertThat(restarted.load()).contains("rotated");
        assertThat(table.rows).containsOnly(
            Map.entry(FORMER_ID, "rotated-by-an-earlier-replica"), Map.entry(ID, "rotated"));
        assertThat(table.copies).isOne();
    }

    @Test
    void should_KeepTheConnectionStoredUnderTheNewName_when_AnEarlierOneExistsToo() {
        table.rows.put(FORMER_ID, "earlier");
        table.rows.put(ID, CONNECTION);

        ConnectionStore store = new ConnectionStore.Jdbc(table, ID, FORMER_ID);

        assertThat(store.load()).contains(CONNECTION);
        assertThat(table.rows).containsOnly(Map.entry(FORMER_ID, "earlier"), Map.entry(ID, CONNECTION));
        assertThat(table.copies).isZero();
    }

    /** An application that never connected has nothing to copy and asks to connect as before. */
    @Test
    void should_StayEmpty_when_NoEarlierConnectionExists() {
        table.rows.put("another-application", "theirs");

        ConnectionStore store = new ConnectionStore.Jdbc(table, ID, FORMER_ID);

        assertThat(store.load()).isEmpty();
        assertThat(table.rows).containsOnly(Map.entry("another-application", "theirs"));
        assertThat(store.create(CONNECTION)).isTrue();
        assertThat(store.load()).contains(CONNECTION);
        assertThat(table.rows).doesNotContainKey(FORMER_ID);
    }

    /** Two replicas that start together both find nothing under the new name; the second to copy changes nothing. */
    @Test
    void should_KeepWhatAnotherReplicaCopied_when_BothStartTogether() {
        table.rows.put(FORMER_ID, CONNECTION);
        table.beforeCopy = () -> table.rows.put(ID, "copied-by-another-replica");

        ConnectionStore store = new ConnectionStore.Jdbc(table, ID, FORMER_ID);

        assertThat(store.load()).contains("copied-by-another-replica");
        assertThat(table.rows).containsEntry(FORMER_ID, CONNECTION);
    }

    @Test
    void should_CopyNothing_when_NoEarlierNameIsGivenOrItIsTheSame() {
        table.rows.put(FORMER_ID, CONNECTION);

        assertThat(new ConnectionStore.Jdbc(table, ID).load()).isEmpty();
        assertThat(new ConnectionStore.Jdbc(table, ID, null).load()).isEmpty();
        assertThat(new ConnectionStore.Jdbc(table, FORMER_ID, FORMER_ID).load()).contains(CONNECTION);

        assertThat(table.copies).isZero();
        assertThat(table.rows).containsOnly(Map.entry(FORMER_ID, CONNECTION));
    }

    /** The copy is the store's only new statement: storing and replacing a connection work on its own row as before. */
    @Test
    void should_StoreAndReplaceOnlyItsOwnConnection() {
        ConnectionStore store = new ConnectionStore.Jdbc(table, ID, FORMER_ID);
        ConnectionStore other = new ConnectionStore.Jdbc(table, "another-application");

        assertThat(store.create("first")).isTrue();
        assertThat(store.create("second")).isFalse();
        assertThat(other.create("theirs")).isTrue();
        assertThat(store.compareAndSet("stale", "third")).isFalse();
        assertThat(store.compareAndSet("first", "third")).isTrue();

        assertThat(store.load()).contains("third");
        assertThat(other.load()).contains("theirs");
    }

    /** The stand-in refuses anything but the store's own statements, so a changed statement is noticed here. */
    @Test
    void should_UnderstandOnlyTheStoresStatements() {
        assertThatThrownBy(() -> table.update("DELETE FROM velode_identity_connection WHERE id = ?", ID))
            .isInstanceOf(IllegalArgumentException.class);
    }

    /**
     * The table as a database keeps it: one connection per id, and an id stored twice is a duplicate key. It answers
     * the statements {@link ConnectionStore.Jdbc} sends and no others. An application's connection check reads it
     * from its own thread, so one statement runs at a time.
     */
    static final class Table extends JdbcTemplate {

        final Map<String, String> rows = new LinkedHashMap<>();
        final List<String> statements = new ArrayList<>();
        int copies;
        /** Runs between the store finding no connection under its name and copying the earlier one. */
        private Runnable beforeCopy = () -> { };

        /** No database is behind the stand-in for an application that takes it as its own to look for. */
        @Override
        public void afterPropertiesSet() {
        }

        @Override
        public synchronized void execute(String sql) {
            String statement = said(sql);
            if (!statement.equals("CREATE TABLE IF NOT EXISTS velode_identity_connection ("
                + " id VARCHAR(64) NOT NULL PRIMARY KEY, connection VARCHAR(512) NOT NULL )")) {
                throw new IllegalArgumentException(statement);
            }
        }

        @Override
        public synchronized <T> List<T> queryForList(String sql, Class<T> elementType, Object... arguments) {
            String statement = said(sql);
            if (!statement.equals("SELECT connection FROM velode_identity_connection WHERE id = ?")
                || arguments.length != 1) {
                throw new IllegalArgumentException(statement);
            }
            String connection = rows.get((String) arguments[0]);
            return connection == null ? List.of() : List.of(elementType.cast(connection));
        }

        @Override
        public synchronized int update(String sql, Object... arguments) {
            String statement = said(sql);
            switch (statement) {
                case "INSERT INTO velode_identity_connection (id, connection) VALUES (?, ?)" -> {
                    insert((String) arguments[0], (String) arguments[1]);
                    return 1;
                }
                case "INSERT INTO velode_identity_connection (id, connection)"
                    + " SELECT ?, connection FROM velode_identity_connection WHERE id = ?" -> {
                    beforeCopy.run();
                    String copied = rows.get((String) arguments[1]);
                    if (copied == null) {
                        return 0;
                    }
                    insert((String) arguments[0], copied);
                    copies++;
                    return 1;
                }
                case "UPDATE velode_identity_connection SET connection = ? WHERE id = ? AND connection = ?" -> {
                    return rows.replace((String) arguments[1], (String) arguments[2], (String) arguments[0]) ? 1 : 0;
                }
                default -> throw new IllegalArgumentException(statement);
            }
        }

        private void insert(String id, String connection) {
            if (rows.containsKey(id)) {
                throw new DuplicateKeyException("Duplicate entry for the primary key: " + id);
            }
            rows.put(id, connection);
        }

        /** The statement on one line, as a database reads it. */
        private String said(String sql) {
            String statement = sql.strip().replaceAll("\\s+", " ");
            statements.add(statement);
            return statement;
        }
    }
}
