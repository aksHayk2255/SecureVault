/**
 * Fallback module descriptors used only when the backend API is unreachable.
 */

export const AGENT_FALLBACK_DESCRIPTORS = [
  {
    agent_id: "file_analysis_agent",
    name: "File Analysis",
    responsibility: "Validates file types, sizes, filenames, and preliminary sensitivity.",
    phase: "active",
    status: "active",
  },
  {
    agent_id: "encryption_recommendation_agent",
    name: "Encryption Policy",
    responsibility: "Selects AES-256-GCM, RSA-OAEP, or Hybrid AES-RSA for uploaded files.",
    phase: "active",
    status: "active",
  },
  {
    agent_id: "key_management_agent",
    name: "Key Management",
    responsibility: "Generates, wraps, and rotates encryption keys without plaintext storage.",
    phase: "active",
    status: "active",
  },
  {
    agent_id: "access_authentication_agent",
    name: "Access & Authentication",
    responsibility: "Verifies user tokens, Email OTP, Google Authenticator TOTP, and sessions.",
    phase: "active",
    status: "active",
  },
  {
    agent_id: "anomaly_detection_agent",
    name: "Anomaly Detection",
    responsibility: "Monitors login and file access events using rule-based risk thresholds.",
    phase: "active",
    status: "active",
  },
  {
    agent_id: "secure_storage_agent",
    name: "Secure Storage",
    responsibility: "Stores encrypted files, verifies SHA-256 integrity, and manages quarantine.",
    phase: "active",
    status: "active",
  },
  {
    agent_id: "alert_notification_agent",
    name: "Alerts & Notifications",
    responsibility: "Delivers deduplicated in-app and email alerts for security events.",
    phase: "active",
    status: "active",
  },
];
