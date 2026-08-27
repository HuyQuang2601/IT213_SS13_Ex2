package com.ex2;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.regex.Pattern;
import java.util.regex.Matcher;

public class LogisticsSecurityValidator {

    private static final Pattern DANGEROUS_KEYWORDS = Pattern.compile(
        "(?i)\\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE)\\b|--|;"
    );
    
    private static final Pattern LIMIT_PATTERN = Pattern.compile(
        "(?i)\\bLIMIT\\s+(\\d+)"
    );
    
    private static final Pattern SELECT_PATTERN = Pattern.compile(
        "(?i)^\\s*SELECT"
    );

    public static String validateSql(String rawSql) {
        if (rawSql == null || rawSql.trim().isEmpty()) {
            throw new SecurityException("SQL query cannot be null or empty");
        }

        String trimmedSql = rawSql.trim();

        // Check if it starts with SELECT
        if (!SELECT_PATTERN.matcher(trimmedSql).find()) {
            throw new SecurityException("Only SELECT queries are allowed");
        }

        // Check for dangerous keywords
        Matcher dangerousMatcher = DANGEROUS_KEYWORDS.matcher(trimmedSql);
        if (dangerousMatcher.find()) {
            throw new SecurityException("Dangerous SQL keywords detected: " + dangerousMatcher.group());
        }

        // Check for existing LIMIT
        Matcher limitMatcher = LIMIT_PATTERN.matcher(trimmedSql);
        if (limitMatcher.find()) {
            int existingLimit = Integer.parseInt(limitMatcher.group(1));
            if (existingLimit > 100) {
                // Replace with LIMIT 100
                return trimmedSql.replaceAll("(?i)\\bLIMIT\\s+\\d+", "LIMIT 100");
            }
            return trimmedSql;
        }

        // Add LIMIT 100 if not present
        return trimmedSql + " LIMIT 100";
    }

    public static Path sanitizeReportPath(String baseDir, String userFileName) {
        if (baseDir == null || baseDir.trim().isEmpty()) {
            throw new SecurityException("Base directory cannot be null or empty");
        }

        if (userFileName == null || userFileName.trim().isEmpty()) {
            throw new SecurityException("User file name cannot be null or empty");
        }

        Path basePath = Paths.get(baseDir).normalize();
        Path userPath = basePath.resolve(userFileName).normalize();

        // Check if the resolved path starts with the base directory
        if (!userPath.startsWith(basePath)) {
            throw new SecurityException("Path traversal attack detected: " + userFileName);
        }

        return userPath;
    }
}
