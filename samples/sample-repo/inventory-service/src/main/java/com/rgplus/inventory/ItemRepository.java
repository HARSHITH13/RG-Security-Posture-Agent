package com.rgplus.inventory;

import java.io.InputStream;
import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class ItemRepository {
    private final Connection connection;

    public ItemRepository(Connection connection) {
        this.connection = connection;
    }

    public ResultSet findBySku(String sku) throws SQLException {
        Statement stmt = connection.createStatement();
        return stmt.executeQuery("SELECT * FROM items WHERE sku = '" + sku + "'");
    }

    public Object importSnapshot(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject();
    }

    public byte[] checksum(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(data);
    }

    public void close() {
        try {
            connection.close();
        } catch (SQLException e) {
        }
    }
}
