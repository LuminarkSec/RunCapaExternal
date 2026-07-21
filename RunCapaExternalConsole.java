// Run the standalone Mandiant capa executable and annotate the current Ghidra program.
//
// Installation:
//   1. Open Window -> Script Manager in Ghidra.
//   2. Choose Create New Script, select Java, and name it RunCapaExternalConsole.java.
//   3. Replace the generated contents with this file and save it.
//   4. Refresh Script Manager, then run the script from the "capa" category.
//
// Requirements:
//   - A standalone capa executable from a Mandiant capa release.
//   - The original sample file must still be available on disk.
//
// The selected capa executable is remembered after the first run.
// Set CUSTOM_RULES_DIRECTORY below only when you want to override capa's bundled rules.
//
//@category capa
//@menupath Analysis.capa.Run external capa (console)

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.prefs.Preferences;

public class RunCapaExternalConsole extends GhidraScript {

    // Optional: set this to an absolute path to avoid the first-run file chooser.
    // Example Linux:   "/opt/capa/capa"
    // Example Windows: "C:\\Tools\\capa\\capa.exe"
    private static final String CAPA_EXECUTABLE = "";

    // Optional: set this to a capa rules directory. Blank uses rules bundled with capa.
    private static final String CUSTOM_RULES_DIRECTORY = "";

    private static final boolean REQUIRE_SAMPLE_SHA256_MATCH = true;
    // Labels are disabled by default because a label at a function entry can become
    // the function's primary symbol and produce very long namespace-qualified names.
    private static final boolean ADD_LABELS = false;

    // capa library rules support higher-level matches and are normally too noisy to
    // annotate directly. Set this to true to include rules whose metadata has lib: true.
    private static final boolean ANNOTATE_LIBRARY_RULES = false;

    private static final boolean ADD_COMMENTS = true;
    private static final boolean ADD_BOOKMARKS = true;

    // Completion details are always written to Ghidra's console. Set this to true
    // only when you also want a modal message box after a successful run.
    private static final boolean SHOW_COMPLETION_POPUP = false;

    private static final String PREF_CAPA_EXECUTABLE = "capaExecutable";
    private static final String SCRIPT_VERSION = "1.4-windows-path";

    @Override
    protected void run() throws Exception {
        println("RunCapaExternalConsole " + SCRIPT_VERSION + " starting");

        if (currentProgram == null) {
            popup("Open a program before running capa.");
            return;
        }

        CapaRunResult runResult = null;
        try {
            Path executable = resolveCapaExecutable();
            Path rulesDirectory = pathOrNull(CUSTOM_RULES_DIRECTORY);
            Path sample = resolveSample(currentProgram);

            CapaSettings settings = new CapaSettings(
                executable,
                rulesDirectory,
                REQUIRE_SAMPLE_SHA256_MATCH,
                ADD_LABELS,
                ADD_COMMENTS,
                ADD_BOOKMARKS);

            validate(settings, sample);
            verifySample(currentProgram, settings, sample, monitor);
            monitor.checkCancelled();

            CapaRunner runner = new CapaRunner();
            runResult = runner.run(settings, sample, monitor);

            if (runResult.exitCode != 0) {
                String details = runResult.stderr.isBlank()
                    ? "capa exited with code " + runResult.exitCode
                    : runResult.stderr.trim();
                throw new IOException(details);
            }
            if (!Files.isRegularFile(runResult.jsonPath) || Files.size(runResult.jsonPath) == 0) {
                throw new IOException("capa completed without producing JSON output");
            }

            monitor.setMessage("Parsing capa JSON");
            Object resultDocument = MiniJson.parse(runResult.jsonPath);
            if (JsonValues.object(resultDocument).get("rules") == null) {
                throw new IOException("The capa output is not a result document: missing 'rules'");
            }

            monitor.checkCancelled();
            CapaAnnotationSummary summary = new CapaAnnotator().annotate(
                currentProgram, resultDocument, settings, monitor);

            String message = summary.toDisplayString();
            String warnings = runResult.stderr == null ? "" : runResult.stderr.trim();
            if (!warnings.isBlank()) {
                message += "\n\nWarnings from capa:\n" + warnings;
            }
            println(message);
            if (SHOW_COMPLETION_POPUP) {
                popup(message);
            }
        }
        catch (CancelledException e) {
            println("capa run cancelled; no partial annotation transaction was retained.");
            throw e;
        }
        catch (Exception e) {
            String message = e.getMessage() == null ? e.toString() : e.getMessage();
            println("capa External failed: " + message);
            popup("capa External failed:\n\n" + message);
        }
        finally {
            CapaRunner.deleteTemporaryResult(runResult);
        }
    }

    private Path resolveCapaExecutable() throws Exception {
        Path configured = pathOrNull(CAPA_EXECUTABLE);
        if (configured != null) {
            return configured;
        }

        Preferences preferences = Preferences.userNodeForPackage(RunCapaExternalConsole.class);
        try {
            Path saved = pathOrNull(preferences.get(PREF_CAPA_EXECUTABLE, ""));
            if (saved != null && Files.isRegularFile(saved)) {
                return saved;
            }
        }
        catch (RuntimeException ignored) {
            // Preferences are a convenience only; fall back to the chooser.
        }

        File selected = askFile("Select the standalone capa executable", "Select capa");
        Path executable = selected.toPath().toAbsolutePath().normalize();
        try {
            preferences.put(PREF_CAPA_EXECUTABLE, executable.toString());
        }
        catch (RuntimeException ignored) {
            // The script still works when preferences cannot be persisted.
        }
        return executable;
    }

    private Path resolveSample(Program program) throws Exception {
        Path stored = pathOrNull(program.getExecutablePath());
        if (stored != null && Files.isRegularFile(stored)) {
            return stored;
        }

        File selected = askFile(
            "Select the original file imported into Ghidra",
            "Select sample");
        return selected.toPath().toAbsolutePath().normalize();
    }

    private static void validate(CapaSettings settings, Path sample) {
        if (settings.executable == null || !Files.isRegularFile(settings.executable)) {
            throw new IllegalArgumentException(
                "The capa executable does not exist or is not a file:\n" + settings.executable);
        }
        if (settings.rulesDirectory != null && !Files.isDirectory(settings.rulesDirectory)) {
            throw new IllegalArgumentException(
                "The custom rules path is not a directory:\n" + settings.rulesDirectory);
        }
        if (sample == null || !Files.isRegularFile(sample)) {
            throw new IllegalArgumentException(
                "The original sample is not available on disk:\n" + sample);
        }
        if (!settings.addLabels && !settings.addComments && !settings.addBookmarks) {
            throw new IllegalArgumentException("Enable at least one annotation option in the script.");
        }
    }

    private static Path pathOrNull(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }

        String pathText = value.trim();

        // Some Ghidra imports store Windows drive paths in URI-like form,
        // for example /C:/Users/name/sample.exe. Windows Path treats the
        // leading slash as part of the path, so remove it only when running
        // on Windows and the remainder begins with a drive letter.
        if (isWindowsDrivePathWithLeadingSlash(pathText)) {
            pathText = pathText.substring(1);
        }

        try {
            return Paths.get(pathText).toAbsolutePath().normalize();
        }
        catch (InvalidPathException e) {
            throw new IllegalArgumentException("Invalid path: " + value, e);
        }
    }

    private static boolean isWindowsDrivePathWithLeadingSlash(String value) {
        if (!System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
            return false;
        }
        return value.length() >= 4 &&
            value.charAt(0) == '/' &&
            Character.isLetter(value.charAt(1)) &&
            value.charAt(2) == ':' &&
            (value.charAt(3) == '/' || value.charAt(3) == '\\');
    }

    private static void verifySample(
            Program program,
            CapaSettings settings,
            Path sample,
            TaskMonitor monitor) throws IOException, CancelledException {
        if (!settings.requireHashMatch) {
            return;
        }

        String expected = program.getExecutableSHA256();
        if (expected == null || expected.isBlank()) {
            return;
        }

        String actual = FileHash.sha256(sample, monitor);
        if (!expected.trim().toLowerCase(Locale.ROOT).equals(actual)) {
            throw new IOException(
                "Sample SHA-256 does not match the file imported into Ghidra.\n" +
                "Ghidra: " + expected + "\n" +
                "File:   " + actual + "\n" +
                "No annotations were applied.");
        }
    }

    private static final class CapaSettings {
        final Path executable;
        final Path rulesDirectory;
        final boolean requireHashMatch;
        final boolean addLabels;
        final boolean addComments;
        final boolean addBookmarks;

        CapaSettings(
                Path executable,
                Path rulesDirectory,
                boolean requireHashMatch,
                boolean addLabels,
                boolean addComments,
                boolean addBookmarks) {
            this.executable = executable;
            this.rulesDirectory = rulesDirectory;
            this.requireHashMatch = requireHashMatch;
            this.addLabels = addLabels;
            this.addComments = addComments;
            this.addBookmarks = addBookmarks;
        }
    }

    private static final class CapaRunResult {
        final Path jsonPath;
        final String stderr;
        final int exitCode;

        CapaRunResult(Path jsonPath, String stderr, int exitCode) {
            this.jsonPath = jsonPath;
            this.stderr = stderr;
            this.exitCode = exitCode;
        }
    }

    private static final class CapaRunner {
        private static final long MAX_JSON_BYTES = 512L * 1024L * 1024L;
        private static final int MAX_ERROR_CHARS = 64 * 1024;

        CapaRunResult run(CapaSettings settings, Path sample, TaskMonitor monitor)
                throws IOException, InterruptedException, CancelledException {
            Path tempDirectory = Files.createTempDirectory("ghidra-capa-");
            Path json = tempDirectory.resolve("capa-result.json");
            Path stderr = tempDirectory.resolve("capa-stderr.txt");
            boolean returnedResult = false;

            try {
                List<String> command = new ArrayList<>();
                command.add(settings.executable.toString());
                command.add("-j");
                if (settings.rulesDirectory != null) {
                    command.add("-r");
                    command.add(settings.rulesDirectory.toString());
                }
                command.add(sample.toString());

                monitor.setIndeterminate(true);
                monitor.setMessage("Running capa against " + sample.getFileName());

                Process process = new ProcessBuilder(command)
                    .redirectOutput(json.toFile())
                    .redirectError(stderr.toFile())
                    .start();

                try {
                    while (!process.waitFor(200, TimeUnit.MILLISECONDS)) {
                        if (monitor.isCancelled()) {
                            terminate(process);
                            throw new CancelledException();
                        }
                    }
                }
                catch (InterruptedException e) {
                    terminate(process);
                    Thread.currentThread().interrupt();
                    throw e;
                }

                String errorText = readLimited(stderr, MAX_ERROR_CHARS);
                int exitCode = process.exitValue();
                if (Files.exists(json) && Files.size(json) > MAX_JSON_BYTES) {
                    throw new IOException("capa JSON output exceeded 512 MiB");
                }

                returnedResult = true;
                return new CapaRunResult(json, errorText, exitCode);
            }
            finally {
                if (!returnedResult) {
                    deleteTemporaryDirectory(tempDirectory);
                }
            }
        }

        static void deleteTemporaryResult(CapaRunResult result) {
            if (result != null) {
                deleteTemporaryDirectory(result.jsonPath.getParent());
            }
        }

        private static void terminate(Process process) throws InterruptedException {
            process.destroy();
            if (!process.waitFor(2, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                process.waitFor(2, TimeUnit.SECONDS);
            }
        }

        private static void deleteTemporaryDirectory(Path directory) {
            if (directory == null) {
                return;
            }
            try {
                Files.deleteIfExists(directory.resolve("capa-result.json"));
                Files.deleteIfExists(directory.resolve("capa-stderr.txt"));
                Files.deleteIfExists(directory);
            }
            catch (IOException ignored) {
                // A failed clean-up is harmless; the OS temporary directory will contain the files.
            }
        }

        private static String readLimited(Path path, int maxChars) throws IOException {
            if (!Files.exists(path)) {
                return "";
            }
            StringBuilder text = new StringBuilder(Math.min(maxChars, 4096));
            try (Reader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
                char[] buffer = new char[4096];
                while (text.length() <= maxChars) {
                    int count = reader.read(buffer, 0, Math.min(buffer.length, maxChars + 1 - text.length()));
                    if (count < 0) {
                        return text.toString();
                    }
                    text.append(buffer, 0, count);
                }
            }
            return text.substring(0, maxChars) + "\n[stderr truncated]";
        }
    }

    private static final class FileHash {
        private FileHash() {
        }

        static String sha256(Path path, TaskMonitor monitor) throws IOException, CancelledException {
            MessageDigest digest;
            try {
                digest = MessageDigest.getInstance("SHA-256");
            }
            catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 is unavailable", e);
            }

            monitor.setMessage("Verifying sample SHA-256");
            byte[] buffer = new byte[1024 * 1024];
            try (InputStream input = new BufferedInputStream(Files.newInputStream(path))) {
                while (true) {
                    monitor.checkCancelled();
                    int count = input.read(buffer);
                    if (count < 0) {
                        break;
                    }
                    digest.update(buffer, 0, count);
                }
            }
            return HexFormat.of().formatHex(digest.digest());
        }
    }

    private static final class JsonValues {
        private JsonValues() {
        }

        @SuppressWarnings("unchecked")
        static Map<String, Object> object(Object value) {
            return value instanceof Map<?, ?> ? (Map<String, Object>) value : Collections.emptyMap();
        }

        @SuppressWarnings("unchecked")
        static List<Object> array(Object value) {
            return value instanceof List<?> ? (List<Object>) value : Collections.emptyList();
        }

        static String string(Object value, String fallback) {
            return value instanceof String ? (String) value : fallback;
        }

        static boolean bool(Object value, boolean fallback) {
            return value instanceof Boolean ? (Boolean) value : fallback;
        }

        static BigInteger integer(Object value) {
            if (value instanceof BigInteger) {
                return (BigInteger) value;
            }
            if (value instanceof BigDecimal) {
                try {
                    return ((BigDecimal) value).toBigIntegerExact();
                }
                catch (ArithmeticException ignored) {
                    return null;
                }
            }
            if (value instanceof Number) {
                return BigInteger.valueOf(((Number) value).longValue());
            }
            if (value instanceof String) {
                String text = ((String) value).trim().replace("_", "");
                try {
                    boolean negative = text.startsWith("-");
                    String unsigned = negative ? text.substring(1) : text;
                    BigInteger parsed;
                    if (unsigned.startsWith("0x") || unsigned.startsWith("0X")) {
                        parsed = new BigInteger(unsigned.substring(2), 16);
                    }
                    else {
                        parsed = new BigInteger(unsigned, 10);
                    }
                    return negative ? parsed.negate() : parsed;
                }
                catch (NumberFormatException ignored) {
                    return null;
                }
            }
            return null;
        }

        static Object path(Object root, String... keys) {
            Object current = root;
            for (String key : keys) {
                current = object(current).get(key);
                if (current == null) {
                    return null;
                }
            }
            return current;
        }
    }

    /**
     * Small dependency-free JSON parser. It is intentionally limited to JSON and
     * returns Maps, Lists, Strings, Booleans, null, BigInteger and BigDecimal.
     */
    private static final class MiniJson {
        private MiniJson() {
        }

        static Object parse(Path path) throws IOException {
            try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
                return parse(reader);
            }
        }

        static Object parse(Reader reader) throws IOException {
            Parser parser = new Parser(reader);
            Object value = parser.readValue();
            parser.skipWhitespace();
            if (parser.peek() != -1) {
                throw parser.error("Unexpected trailing content");
            }
            return value;
        }

        private static final class Parser {
            private final Reader reader;
            private int next = Integer.MIN_VALUE;
            private long offset;

            Parser(Reader reader) {
                this.reader = reader;
            }

            Object readValue() throws IOException {
                skipWhitespace();
                int c = peek();
                return switch (c) {
                    case '{' -> readObject();
                    case '[' -> readArray();
                    case '"' -> readString();
                    case 't' -> readLiteral("true", Boolean.TRUE);
                    case 'f' -> readLiteral("false", Boolean.FALSE);
                    case 'n' -> readLiteral("null", null);
                    default -> {
                        if (c == '-' || (c >= '0' && c <= '9')) {
                            yield readNumber();
                        }
                        throw error("Expected a JSON value");
                    }
                };
            }

            private Map<String, Object> readObject() throws IOException {
                expect('{');
                LinkedHashMap<String, Object> result = new LinkedHashMap<>();
                skipWhitespace();
                if (peek() == '}') {
                    read();
                    return result;
                }
                while (true) {
                    skipWhitespace();
                    if (peek() != '"') {
                        throw error("Expected an object key");
                    }
                    String key = readString();
                    skipWhitespace();
                    expect(':');
                    Object value = readValue();
                    result.put(key, value);
                    skipWhitespace();
                    int separator = read();
                    if (separator == '}') {
                        return result;
                    }
                    if (separator != ',') {
                        throw error("Expected ',' or '}'");
                    }
                }
            }

            private List<Object> readArray() throws IOException {
                expect('[');
                ArrayList<Object> result = new ArrayList<>();
                skipWhitespace();
                if (peek() == ']') {
                    read();
                    return result;
                }
                while (true) {
                    result.add(readValue());
                    skipWhitespace();
                    int separator = read();
                    if (separator == ']') {
                        return result;
                    }
                    if (separator != ',') {
                        throw error("Expected ',' or ']'");
                    }
                }
            }

            private String readString() throws IOException {
                expect('"');
                StringBuilder out = new StringBuilder();
                while (true) {
                    int c = read();
                    if (c == -1) {
                        throw error("Unterminated string");
                    }
                    if (c == '"') {
                        return out.toString();
                    }
                    if (c == '\\') {
                        int escaped = read();
                        switch (escaped) {
                            case '"', '\\', '/' -> out.append((char) escaped);
                            case 'b' -> out.append('\b');
                            case 'f' -> out.append('\f');
                            case 'n' -> out.append('\n');
                            case 'r' -> out.append('\r');
                            case 't' -> out.append('\t');
                            case 'u' -> appendUnicodeEscape(out);
                            default -> throw error("Invalid escape sequence");
                        }
                    }
                    else {
                        if (c < 0x20) {
                            throw error("Control character in string");
                        }
                        out.append((char) c);
                    }
                }
            }

            private void appendUnicodeEscape(StringBuilder out) throws IOException {
                int value = 0;
                for (int i = 0; i < 4; i++) {
                    int c = read();
                    int digit = Character.digit(c, 16);
                    if (digit < 0) {
                        throw error("Invalid Unicode escape");
                    }
                    value = (value << 4) | digit;
                }
                out.append((char) value);
            }

            private Object readNumber() throws IOException {
                StringBuilder text = new StringBuilder();
                if (peek() == '-') {
                    text.append((char) read());
                }
                if (peek() == '0') {
                    text.append((char) read());
                }
                else {
                    readDigits(text, true);
                }
                boolean decimal = false;
                if (peek() == '.') {
                    decimal = true;
                    text.append((char) read());
                    readDigits(text, true);
                }
                if (peek() == 'e' || peek() == 'E') {
                    decimal = true;
                    text.append((char) read());
                    if (peek() == '+' || peek() == '-') {
                        text.append((char) read());
                    }
                    readDigits(text, true);
                }
                try {
                    return decimal ? new BigDecimal(text.toString()) : new BigInteger(text.toString());
                }
                catch (NumberFormatException e) {
                    throw error("Invalid number");
                }
            }

            private void readDigits(StringBuilder out, boolean requireOne) throws IOException {
                int count = 0;
                while (peek() >= '0' && peek() <= '9') {
                    out.append((char) read());
                    count++;
                }
                if (requireOne && count == 0) {
                    throw error("Expected a digit");
                }
            }

            private Object readLiteral(String literal, Object value) throws IOException {
                for (int i = 0; i < literal.length(); i++) {
                    if (read() != literal.charAt(i)) {
                        throw error("Invalid literal");
                    }
                }
                return value;
            }

            void skipWhitespace() throws IOException {
                while (true) {
                    int c = peek();
                    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                        read();
                    }
                    else {
                        return;
                    }
                }
            }

            private void expect(char expected) throws IOException {
                int actual = read();
                if (actual != expected) {
                    throw error("Expected '" + expected + "'");
                }
            }

            int peek() throws IOException {
                if (next == Integer.MIN_VALUE) {
                    next = reader.read();
                }
                return next;
            }

            int read() throws IOException {
                int value;
                if (next != Integer.MIN_VALUE) {
                    value = next;
                    next = Integer.MIN_VALUE;
                }
                else {
                    value = reader.read();
                }
                if (value != -1) {
                    offset++;
                }
                return value;
            }

            IOException error(String message) {
                return new IOException(message + " at character " + offset);
            }
        }
    }

    private static final class CapaAddressMapper {
        private final Program program;
        private final AddressSpace defaultSpace;
        private final BigInteger programBase;
        private final BigInteger reportBase;

        CapaAddressMapper(Program program, Object resultDocument) {
            this.program = program;
            this.defaultSpace = program.getAddressFactory().getDefaultAddressSpace();
            this.programBase = unsigned(program.getImageBase().getOffset());
            Object baseAddress = JsonValues.path(resultDocument, "meta", "analysis", "base_address");
            if (baseAddress == null) {
                baseAddress = JsonValues.path(resultDocument, "meta", "analysis", "baseAddress");
            }
            this.reportBase = addressValue(baseAddress);
        }

        Address map(Object capaAddress) {
            if (capaAddress == null) {
                return null;
            }
            if (!(capaAddress instanceof Map<?, ?>)) {
                return mapAbsolute(JsonValues.integer(capaAddress));
            }

            Map<String, Object> address = JsonValues.object(capaAddress);
            String type = JsonValues.string(address.get("type"), "absolute")
                .toLowerCase(Locale.ROOT)
                .replace('_', ' ')
                .trim();
            BigInteger value = JsonValues.integer(address.get("value"));
            if (value == null) {
                return null;
            }

            return switch (type) {
                case "absolute", "va", "virtual address" -> mapAbsolute(value);
                case "relative", "rva", "relative virtual address" -> mapInDefaultSpace(programBase.add(value));
                case "file", "file offset" -> mapFileOffset(value);
                case "no address", "process", "thread", "call" -> null;
                default -> null;
            };
        }

        private Address mapAbsolute(BigInteger value) {
            if (value == null) {
                return null;
            }
            BigInteger mapped = reportBase == null ? value : programBase.add(value.subtract(reportBase));
            return mapInDefaultSpace(mapped);
        }

        private Address mapFileOffset(BigInteger value) {
            if (value.signum() < 0 || value.bitLength() > 63) {
                return null;
            }
            List<Address> addresses = program.getMemory().locateAddressesForFileOffset(value.longValue());
            for (Address address : addresses) {
                if (program.getMemory().contains(address)) {
                    return address;
                }
            }
            return null;
        }

        private Address mapInDefaultSpace(BigInteger value) {
            if (value == null || value.signum() < 0 || value.bitLength() > 64) {
                return null;
            }
            try {
                Address address = defaultSpace.getAddress(value.longValue());
                return program.getMemory().contains(address) ? address : null;
            }
            catch (RuntimeException e) {
                return null;
            }
        }

        private static BigInteger addressValue(Object address) {
            if (address instanceof Map<?, ?>) {
                return JsonValues.integer(JsonValues.object(address).get("value"));
            }
            return JsonValues.integer(address);
        }

        private static BigInteger unsigned(long value) {
            return new BigInteger(Long.toUnsignedString(value));
        }
    }

    private static final class CapaAnnotationSummary {
        int matchedRules;
        int matchInstances;
        int functionsAnnotated;
        int labelsAdded;
        int commentsAdded;
        int bookmarksAdded;
        int unmappedLocations;

        String toDisplayString() {
            return "Matched rules: " + matchedRules +
                "\nMatch instances: " + matchInstances +
                "\nFunctions annotated: " + functionsAnnotated +
                "\nLabels added: " + labelsAdded +
                "\nComments added: " + commentsAdded +
                "\nBookmarks added: " + bookmarksAdded +
                "\nUnmapped locations: " + unmappedLocations;
        }
    }

    private static final class CapaAnnotator {
        private static final String ROOT_NAMESPACE = "capa_external";
        private static final String BOOKMARK_TYPE = "Info";
        private static final String ATTACK_CATEGORY = "capa External::MITRE ATT&CK";
        private static final String MBC_CATEGORY = "capa External::MBC";

        CapaAnnotationSummary annotate(
                Program program,
                Object resultDocument,
                CapaSettings settings,
                TaskMonitor monitor) throws Exception {
            Map<String, Object> root = JsonValues.object(resultDocument);
            Map<String, Object> rules = JsonValues.object(root.get("rules"));
            CapaAddressMapper addressMapper = new CapaAddressMapper(program, resultDocument);
            CapaAnnotationSummary summary = new CapaAnnotationSummary();
            Set<Address> globallyAnnotatedFunctions = new HashSet<>();

            monitor.setIndeterminate(false);
            monitor.initialize(Math.max(1, rules.size()));
            int transaction = program.startTransaction("Apply capa results");
            boolean commit = false;
            try {
                for (Map.Entry<String, Object> entry : rules.entrySet()) {
                    monitor.checkCancelled();
                    monitor.setMessage("Applying capa rule: " + entry.getKey());
                    annotateRule(
                        program,
                        addressMapper,
                        entry.getKey(),
                        JsonValues.object(entry.getValue()),
                        settings,
                        summary,
                        globallyAnnotatedFunctions,
                        monitor);
                    monitor.increment();
                }
                commit = true;
                summary.functionsAnnotated = globallyAnnotatedFunctions.size();
                return summary;
            }
            finally {
                program.endTransaction(transaction, commit);
            }
        }

        private void annotateRule(
                Program program,
                CapaAddressMapper addressMapper,
                String ruleKey,
                Map<String, Object> capability,
                CapaSettings settings,
                CapaAnnotationSummary summary,
                Set<Address> globallyAnnotatedFunctions,
                TaskMonitor monitor) throws Exception {
            List<Object> matches = JsonValues.array(capability.get("matches"));
            if (matches.isEmpty()) {
                return;
            }

            Map<String, Object> meta = JsonValues.object(capability.get("meta"));
            if (!ANNOTATE_LIBRARY_RULES && JsonValues.bool(meta.get("lib"), false)) {
                return;
            }

            String ruleName = JsonValues.string(meta.get("name"), ruleKey);
            String ruleNamespace = JsonValues.string(meta.get("namespace"), "lib");
            String rulePath = ruleNamespace + "/" + ruleName;
            String namespacePath = ROOT_NAMESPACE + "/" + ruleNamespace + "/" + ruleName;
            List<String> attack = mappings(firstNonNull(meta.get("attack"), meta.get("att&ck")));
            List<String> mbc = mappings(meta.get("mbc"));

            summary.matchedRules++;
            Namespace capaNamespace = null;
            if (settings.addLabels) {
                capaNamespace = createNamespacePath(program, namespacePath);
            }

            Set<Address> ruleFunctions = new LinkedHashSet<>();
            List<Evidence> allEvidence = new ArrayList<>();

            for (Object matchObject : matches) {
                monitor.checkCancelled();
                summary.matchInstances++;
                MatchParts match = splitMatch(matchObject);
                Address rootAddress = addressMapper.map(match.address);
                if (rootAddress == null && hasConcreteAddress(match.address)) {
                    summary.unmappedLocations++;
                }

                Function rootFunction = rootAddress == null
                        ? null
                        : program.getFunctionManager().getFunctionContaining(rootAddress);
                if (rootFunction != null) {
                    ruleFunctions.add(rootFunction.getEntryPoint());
                }

                List<RawEvidence> rawEvidence = new ArrayList<>();
                collectEvidence(match.tree, rawEvidence, monitor);
                for (RawEvidence raw : rawEvidence) {
                    Address address = addressMapper.map(raw.location);
                    if (address == null) {
                        if (hasConcreteAddress(raw.location)) {
                            summary.unmappedLocations++;
                        }
                        continue;
                    }
                    Evidence evidence = new Evidence(address, raw.description);
                    allEvidence.add(evidence);
                    Function function = program.getFunctionManager().getFunctionContaining(address);
                    if (function != null) {
                        Address entryPoint = function.getEntryPoint();
                        ruleFunctions.add(entryPoint);
                    }
                }
            }

            for (Address functionEntry : ruleFunctions) {
                monitor.checkCancelled();
                Function function = program.getFunctionManager().getFunctionAt(functionEntry);
                if (function == null) {
                    continue;
                }
                globallyAnnotatedFunctions.add(functionEntry);

                if (settings.addLabels && capaNamespace != null) {
                    SymbolTable symbolTable = program.getSymbolTable();
                    String labelName = function.getName();
                    if (symbolTable.getSymbol(labelName, functionEntry, capaNamespace) == null) {
                        symbolTable.createLabel(functionEntry, labelName, capaNamespace, SourceType.USER_DEFINED);
                        summary.labelsAdded++;
                    }
                }

                if (settings.addComments) {
                    String plateLine = "[capa] " + rulePath;
                    if (appendComment(program.getListing(), functionEntry, CommentType.PLATE, plateLine)) {
                        summary.commentsAdded++;
                    }
                }

                if (settings.addBookmarks) {
                    for (String mapping : attack) {
                        if (appendBookmark(program.getBookmarkManager(), functionEntry, ATTACK_CATEGORY,
                                ruleName + ": " + mapping)) {
                            summary.bookmarksAdded++;
                        }
                    }
                    for (String mapping : mbc) {
                        if (appendBookmark(program.getBookmarkManager(), functionEntry, MBC_CATEGORY,
                                ruleName + ": " + mapping)) {
                            summary.bookmarksAdded++;
                        }
                    }
                }
            }

            if (settings.addComments) {
                Set<String> commentsSeen = new HashSet<>();
                for (Evidence evidence : allEvidence) {
                    monitor.checkCancelled();
                    Function containing = program.getFunctionManager().getFunctionContaining(evidence.address);
                    if (containing != null && evidence.address.equals(containing.getEntryPoint())) {
                        continue;
                    }
                    String line = "[capa] " + evidence.description + " matched in \"" + ruleName + "\"";
                    String key = evidence.address + "\u0000" + line;
                    if (commentsSeen.add(key) && appendComment(
                            program.getListing(), evidence.address, CommentType.PRE, line)) {
                        summary.commentsAdded++;
                    }
                }
            }
        }

        private static MatchParts splitMatch(Object matchObject) {
            List<Object> array = JsonValues.array(matchObject);
            if (array.size() >= 2) {
                return new MatchParts(array.get(0), array.get(1));
            }
            Map<String, Object> object = JsonValues.object(matchObject);
            Object address = firstNonNull(object.get("address"), object.get("location"));
            Object tree = firstNonNull(object.get("match"), object.get("details"));
            if (tree == null) {
                tree = object.get("tree");
            }
            return new MatchParts(address, tree);
        }

        private static void collectEvidence(
                Object matchObject, List<RawEvidence> output, TaskMonitor monitor)
                throws CancelledException {
            monitor.checkCancelled();
            Map<String, Object> match = JsonValues.object(matchObject);
            if (match.isEmpty() || !JsonValues.bool(match.get("success"), true)) {
                return;
            }

            Map<String, Object> node = JsonValues.object(match.get("node"));
            String description = describeNode(node);
            if (description != null) {
                for (Object location : JsonValues.array(match.get("locations"))) {
                    output.add(new RawEvidence(location, description));
                }
            }

            for (Object child : JsonValues.array(match.get("children"))) {
                collectEvidence(child, output, monitor);
            }
        }

        private static String describeNode(Map<String, Object> node) {
            String nodeType = JsonValues.string(node.get("type"), null);
            if (nodeType == null) {
                return null;
            }
            Map<String, Object> payload = JsonValues.object(node.get(nodeType));
            if (payload.isEmpty()) {
                return null;
            }

            String featureType = JsonValues.string(payload.get("type"), nodeType);
            Object value = payload.get(featureType);
            String description = JsonValues.string(payload.get("description"), null);

            String valueText = scalarText(value);
            if (valueText != null && description != null && !description.isBlank()) {
                return featureType + "(" + valueText + ") — " + description;
            }
            if (valueText != null) {
                return featureType + "(" + valueText + ")";
            }
            if (description != null && !description.isBlank()) {
                return "description(" + description + ")";
            }
            return null;
        }

        private static String scalarText(Object value) {
            if (value instanceof String || value instanceof Number) {
                return String.valueOf(value);
            }
            return null;
        }

        private static Namespace createNamespacePath(Program program, String path) throws Exception {
            Namespace parent = program.getGlobalNamespace();
            SymbolTable symbolTable = program.getSymbolTable();
            for (String component : path.split("/")) {
                String clean = sanitiseName(component);
                if (!clean.isEmpty()) {
                    parent = symbolTable.getOrCreateNameSpace(parent, clean, SourceType.USER_DEFINED);
                }
            }
            return parent;
        }

        private static String sanitiseName(String value) {
            String clean = value.trim().replaceAll("\\s+", "-")
                .replaceAll("[^A-Za-z0-9_.$@?-]", "-")
                .replaceAll("-+", "-");
            if (clean.length() > 120) {
                clean = clean.substring(0, 120);
            }
            return clean;
        }

        private static boolean appendComment(
                Listing listing, Address address, CommentType type, String line) {
            String existing = listing.getComment(type, address);
            String updated = appendUniqueLine(existing, line);
            if (updated.equals(existing)) {
                return false;
            }
            listing.setComment(address, type, updated);
            return true;
        }

        private static boolean appendBookmark(
                BookmarkManager manager, Address address, String category, String line) {
            Bookmark existing = manager.getBookmark(address, BOOKMARK_TYPE, category);
            String oldComment = existing == null ? null : existing.getComment();
            String updated = appendUniqueLine(oldComment, line);
            if (updated.equals(oldComment)) {
                return false;
            }
            manager.setBookmark(address, BOOKMARK_TYPE, category, updated);
            return true;
        }

        private static String appendUniqueLine(String existing, String line) {
            if (existing == null || existing.isBlank()) {
                return line;
            }
            for (String oldLine : existing.split("\\R")) {
                if (oldLine.equals(line)) {
                    return existing;
                }
            }
            return existing + "\n" + line;
        }

        private static List<String> mappings(Object value) {
            List<String> result = new ArrayList<>();
            for (Object item : JsonValues.array(value)) {
                if (item instanceof String) {
                    result.add((String) item);
                    continue;
                }
                Map<String, Object> mapping = JsonValues.object(item);
                List<String> parts = new ArrayList<>();
                for (Object part : JsonValues.array(mapping.get("parts"))) {
                    if (part != null) {
                        parts.add(String.valueOf(part));
                    }
                }
                String id = JsonValues.string(mapping.get("id"), "");
                String text = String.join("::", parts);
                if (!id.isBlank()) {
                    text = text.isBlank() ? id : text + " [" + id + "]";
                }
                if (!text.isBlank()) {
                    result.add(text);
                }
            }
            return result;
        }

        private static boolean hasConcreteAddress(Object value) {
            if (value == null) {
                return false;
            }
            Map<String, Object> address = JsonValues.object(value);
            if (address.isEmpty()) {
                return true;
            }
            String type = JsonValues.string(address.get("type"), "absolute").toLowerCase(Locale.ROOT);
            return !type.equals("no address") && address.get("value") != null;
        }

        private static Object firstNonNull(Object first, Object second) {
            return first != null ? first : second;
        }

        private record MatchParts(Object address, Object tree) {
        }

        private record RawEvidence(Object location, String description) {
        }

        private record Evidence(Address address, String description) {
        }
    }
}
