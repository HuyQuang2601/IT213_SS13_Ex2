package com.ex2;

import java.util.regex.Pattern;
import java.util.regex.Matcher;

public record LogIncidentDTO(
    String timestamp,
    String serviceName,
    String hubCode,
    String trackingCode,
    String maskedCustomer,
    String errorMessage
) {
    private static final Pattern TRACKING_CODE_PATTERN = Pattern.compile("^RK-\\d{4}-\\d{3}$");
    private static final Pattern PHONE_PATTERN = Pattern.compile("(\\d{3})(\\d{4})(\\d{3})");

    public LogIncidentDTO {
        // Validate tracking code format
        if (trackingCode != null && !TRACKING_CODE_PATTERN.matcher(trackingCode).matches()) {
            throw new IllegalArgumentException("Invalid tracking code format. Expected: RK-XXXX-XXX");
        }
    }

    public static String maskCustomerInfo(String customerInfo) {
        if (customerInfo == null || customerInfo.trim().isEmpty()) {
            return customerInfo;
        }

        // Mask phone number: 0912345678 -> 091****678
        String masked = PHONE_PATTERN.matcher(customerInfo).replaceAll("$1****$3");

        // Mask name: Nguyen Van An -> N*** A***
        String[] parts = masked.split(" ");
        StringBuilder maskedName = new StringBuilder();
        
        for (String part : parts) {
            if (part.matches("\\d+")) {
                // It's a phone number part, keep as is
                maskedName.append(part).append(" ");
            } else if (part.length() > 0) {
                // Mask name: keep first letter, replace rest with ***
                maskedName.append(part.charAt(0))
                          .append("***")
                          .append(" ");
            }
        }

        return maskedName.toString().trim();
    }

    public static LogIncidentDTO fromRawLog(String rawLog, String customerInfo) {
        // Parse timestamp
        String timestamp = extractField(rawLog, "\\[(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2})\\]");
        
        // Parse service name
        String serviceName = extractField(rawLog, "\\[(\\w+-\\w+)\\]");
        
        // Parse hub code
        String hubCode = extractField(rawLog, "Hub:\\s*(\\w+-\\d+)");
        
        // Parse tracking code
        String trackingCode = extractField(rawLog, "Tracking:\\s*(RK-\\d{4}-\\d{3})");
        
        // Mask customer info
        String maskedCustomer = maskCustomerInfo(customerInfo);
        
        // Parse error message
        String errorMessage = extractField(rawLog, "-\\s*(.+)$");

        return new LogIncidentDTO(timestamp, serviceName, hubCode, trackingCode, maskedCustomer, errorMessage);
    }

    private static String extractField(String text, String regex) {
        Pattern pattern = Pattern.compile(regex);
        Matcher matcher = pattern.matcher(text);
        if (matcher.find()) {
            return matcher.group(1);
        }
        return "";
    }
}
