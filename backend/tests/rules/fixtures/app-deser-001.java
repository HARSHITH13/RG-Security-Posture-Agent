import java.io.*;

class Loader {
    Object read(InputStream in) throws Exception {
        // ruleid: APP-DESER-001.java
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject();
    }

    Object readXml(InputStream in) {
        // ruleid: APP-DESER-001.java
        java.beans.XMLDecoder d = new XMLDecoder(in);
        return d.readObject();
    }

    String readText(InputStream in) throws IOException {
        // ok: APP-DESER-001.java
        BufferedReader r = new BufferedReader(new InputStreamReader(in));
        // ok: APP-DESER-001.java
        return r.readLine();
    }
}
