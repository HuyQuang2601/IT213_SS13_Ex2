package com.ex2;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.nio.file.Paths;

public class LogisticsSecurityTest {

    @Test
    public void testCase1_SafeSql() {
        System.out.println("=== Test Case 1: SQL An toàn ===");
        String safeSql = "SELECT * FROM deliveries WHERE hub_code = 'HN-01'";
        
        try {
            String result = LogisticsSecurityValidator.validateSql(safeSql);
            System.out.println("Input: " + safeSql);
            System.out.println("Output: " + result);
            assertTrue(result.contains("LIMIT 100"), "Should contain LIMIT 100");
            System.out.println("✓ PASSED: LIMIT 100 added successfully");
        } catch (SecurityException e) {
            fail("Should not throw exception for safe SQL: " + e.getMessage());
        }
        System.out.println();
    }

    @Test
    public void testCase2_MaliciousSql() {
        System.out.println("=== Test Case 2: SQL Độc hại ===");
        String maliciousSql = "SELECT * FROM deliveries; DROP TABLE deliveries;";
        
        try {
            LogisticsSecurityValidator.validateSql(maliciousSql);
            fail("Should throw SecurityException for malicious SQL");
        } catch (SecurityException e) {
            System.out.println("Input: " + maliciousSql);
            System.out.println("Exception: " + e.getMessage());
            System.out.println("✓ PASSED: SecurityException thrown as expected");
        }
        System.out.println();
    }

    @Test
    public void testCase3_PathTraversal() {
        System.out.println("=== Test Case 3: Path Traversal ===");
        String baseDir = "D:/reports";
        String maliciousPath = "../../Windows/System32/config.sys";
        
        try {
            Path result = LogisticsSecurityValidator.sanitizeReportPath(baseDir, maliciousPath);
            fail("Should throw SecurityException for path traversal");
        } catch (SecurityException e) {
            System.out.println("Base Dir: " + baseDir);
            System.out.println("Malicious Path: " + maliciousPath);
            System.out.println("Exception: " + e.getMessage());
            System.out.println("✓ PASSED: SecurityException thrown as expected");
        }
        System.out.println();
    }

    @Test
    public void testCase4_PIIMasking() {
        System.out.println("=== Test Case 4: PII Masking ===");
        String customerInfo = "Nguyen Van An (0912345678)";
        
        String masked = LogIncidentDTO.maskCustomerInfo(customerInfo);
        System.out.println("Input: " + customerInfo);
        System.out.println("Masked: " + masked);
        
        assertEquals("N*** V*** A*** (091****678)", masked, "PII should be properly masked");
        System.out.println("✓ PASSED: PII masked correctly");
        System.out.println();
    }

    @Test
    public void additionalTest_SqlWithExistingLimit() {
        System.out.println("=== Additional Test: SQL with existing LIMIT > 100 ===");
        String sql = "SELECT * FROM deliveries LIMIT 500";
        
        try {
            String result = LogisticsSecurityValidator.validateSql(sql);
            System.out.println("Input: " + sql);
            System.out.println("Output: " + result);
            assertTrue(result.contains("LIMIT 100"), "Should be limited to 100");
            assertFalse(result.contains("500"), "Should not contain original limit 500");
            System.out.println("✓ PASSED: LIMIT reduced to 100");
        } catch (SecurityException e) {
            fail("Should not throw exception: " + e.getMessage());
        }
        System.out.println();
    }

    @Test
    public void additionalTest_ValidTrackingCode() {
        System.out.println("=== Additional Test: Valid Tracking Code ===");
        String trackingCode = "RK-2026-001";
        
        try {
            LogIncidentDTO dto = new LogIncidentDTO(
                "2026-08-21 08:30:15",
                "sorting-hub-hn",
                "HN-01",
                trackingCode,
                "N*** A*** (091****678)",
                "Delivery delayed"
            );
            System.out.println("Tracking Code: " + trackingCode);
            System.out.println("✓ PASSED: Valid tracking code accepted");
        } catch (IllegalArgumentException e) {
            fail("Should accept valid tracking code: " + e.getMessage());
        }
        System.out.println();
    }

    @Test
    public void additionalTest_InvalidTrackingCode() {
        System.out.println("=== Additional Test: Invalid Tracking Code ===");
        String trackingCode = "INVALID-123";
        
        try {
            new LogIncidentDTO(
                "2026-08-21 08:30:15",
                "sorting-hub-hn",
                "HN-01",
                trackingCode,
                "N*** A*** (091****678)",
                "Delivery delayed"
            );
            fail("Should reject invalid tracking code");
        } catch (IllegalArgumentException e) {
            System.out.println("Tracking Code: " + trackingCode);
            System.out.println("Exception: " + e.getMessage());
            System.out.println("✓ PASSED: Invalid tracking code rejected");
        }
        System.out.println();
    }

    @Test
    public void additionalTest_SafePath() {
        System.out.println("=== Additional Test: Safe Path ===");
        String baseDir = "D:/reports";
        String safePath = "monthly/report.pdf";
        
        try {
            Path result = LogisticsSecurityValidator.sanitizeReportPath(baseDir, safePath);
            System.out.println("Base Dir: " + baseDir);
            System.out.println("Safe Path: " + safePath);
            System.out.println("Result: " + result);
            assertTrue(result.toString().startsWith(baseDir.replace("/", "\\")), "Path should be within base directory");
            System.out.println("✓ PASSED: Safe path accepted");
        } catch (SecurityException e) {
            fail("Should not throw exception for safe path: " + e.getMessage());
        }
        System.out.println();
    }
}
