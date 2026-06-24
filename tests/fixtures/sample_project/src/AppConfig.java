package com.sampleproject;

// Java file with public class, method, and deliberate secrets

public class AppConfig {

    // private static final String DB_PASSWORD = "java_db_secret_999!";
    // ^^ DELIBERATE SECRET

    private String host;
    private int port;

    public AppConfig(String host, int port) {
        this.host = host;
        this.port = port;
    }

    public String getHost() {
        return host;
    }

    public int getPort() {
        return port;
    }

    public String getConnectionString() {
        return "jdbc:mysql://" + host + ":" + port;
        // ^^ DELIBERATE CONNECTION STRING
    }
}

class InternalHelper {
    // package-private class; should NOT be extracted

    public void doInternalWork() {
        System.out.println("internal");
    }
}
