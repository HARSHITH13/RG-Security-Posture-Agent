import java.sql.*;

class Repo {
    ResultSet find(Connection c, String id) throws SQLException {
        Statement stmt = c.createStatement();
        // ruleid: APP-SQLI-001.java
        return stmt.executeQuery("SELECT * FROM items WHERE id = " + id);
    }

    void update(Connection c, String name) throws SQLException {
        Statement stmt = c.createStatement();
        // ruleid: APP-SQLI-001.java
        stmt.executeUpdate(String.format("UPDATE items SET name = '%s'", name));
    }

    ResultSet byName(Connection c, String name) throws SQLException {
        Statement stmt = c.createStatement();
        // ruleid: APP-SQLI-001.java
        return stmt.executeQuery("SELECT * FROM items WHERE name = '" + name + "'");
    }

    ResultSet safe(Connection c, String id) throws SQLException {
        // ok: APP-SQLI-001.java
        PreparedStatement ps = c.prepareStatement("SELECT * FROM items WHERE id = ?");
        ps.setString(1, id);
        // ok: APP-SQLI-001.java
        return ps.executeQuery();
    }
}
