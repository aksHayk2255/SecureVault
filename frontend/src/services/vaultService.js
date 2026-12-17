import { apiClient } from "./apiClient";

export const vaultService = {
  async getHealth() {
    const { data } = await apiClient.get("/health");
    return data;
  },

  async listAgents() {
    const { data } = await apiClient.get("/agents");
    return data;
  },

  async getVaultOverview() {
    const { data } = await apiClient.get("/vault/overview");
    return data;
  },

  async getVaultDashboard() {
    const { data } = await apiClient.get("/vault/dashboard");
    return data;
  },

  async previewAgentContract(agentId) {
    const { data } = await apiClient.post(`/agents/${agentId}/preview`);
    return data;
  },

  async analyzeFile(file) {
    const formData = new FormData();
    formData.append("file", file);
    const { data } = await apiClient.post("/files/analyze", formData, {
      headers: {
        "Content-Type": "multipart/form-data",
      },
    });
    return data;
  },

  async getSupportedTypes() {
    const { data } = await apiClient.get("/files/supported-types");
    return data;
  },

  async recommendEncryptionFromAnalysis(analysis, options = {}) {
    const { data } = await apiClient.post("/encryption/recommend-from-analysis", {
      analysis,
      intended_for_sharing: Boolean(options.intendedForSharing),
      small_payload_key_wrap_only: Boolean(options.smallPayloadKeyWrapOnly),
    });
    return data;
  },

  async recommendForFile(file, options = {}) {
    const formData = new FormData();
    formData.append("file", file);
    formData.append("intended_for_sharing", String(Boolean(options.intendedForSharing)));
    formData.append("small_payload_key_wrap_only", String(Boolean(options.smallPayloadKeyWrapOnly)));
    const { data } = await apiClient.post("/encryption/recommend", formData, {
      headers: {
        "Content-Type": "multipart/form-data",
      },
    });
    return data;
  },

  async getKeyManagementStatus() {
    const { data } = await apiClient.get("/keys/status");
    return data;
  },

  async generateKeyMetadata({ fileId, algorithm, rsaKeyBits = 2048 }) {
    const { data } = await apiClient.post("/keys/generate", {
      file_id: fileId,
      algorithm,
      rsa_key_bits: rsaKeyBits,
    });
    return data;
  },

  async rotateKeyMetadata(keyId) {
    const { data } = await apiClient.post("/keys/rotate", { key_id: keyId });
    return data;
  },

  async encryptFile(file, options = {}) {
    const formData = new FormData();
    formData.append("file", file);
    formData.append("intended_for_sharing", String(Boolean(options.intendedForSharing)));
    formData.append("small_payload_key_wrap_only", String(Boolean(options.smallPayloadKeyWrapOnly)));
    formData.append("rsa_key_bits", String(options.rsaKeyBits || 2048));
    const { data } = await apiClient.post("/encryption/encrypt", formData, {
      headers: {
        "Content-Type": "multipart/form-data",
      },
    });
    return data;
  },

  async uploadVaultFile(file, options = {}) {
    const formData = new FormData();
    formData.append("file", file);
    formData.append("confirm_encryption", String(options.confirmEncryption !== false));
    formData.append("intended_for_sharing", String(Boolean(options.intendedForSharing)));
    formData.append("small_payload_key_wrap_only", String(Boolean(options.smallPayloadKeyWrapOnly)));
    formData.append("rsa_key_bits", String(options.rsaKeyBits || 2048));
    const { data } = await apiClient.post("/vault/files", formData, {
      headers: {
        "Content-Type": "multipart/form-data",
      },
    });
    return data;
  },

  async listEncryptedFiles() {
    const { data } = await apiClient.get("/encryption/files");
    return data;
  },

  async getEncryptedFileMetadata(fileId) {
    const { data } = await apiClient.get(`/encryption/${fileId}/metadata`);
    return data;
  },

  async decryptAndDownloadFile(fileId) {
    const response = await apiClient.post(
      "/encryption/decrypt",
      { file_id: fileId },
      { responseType: "blob" }
    );
    return response.data;
  },

  async listStorageFiles() {
    const { data } = await apiClient.get("/storage/files");
    return data;
  },

  async getStorageOverview() {
    const { data } = await apiClient.get("/storage/overview");
    return data;
  },

  async quarantineStorageFile(fileId, reason) {
    const { data } = await apiClient.post(`/storage/${fileId}/quarantine`, { reason });
    return data;
  },

  async restoreStorageFile(fileId, authorizationNote = "Authorized security review completed") {
    const { data } = await apiClient.post(`/storage/${fileId}/restore`, {
      authorization_note: authorizationNote,
    });
    return data;
  },

  async deleteStorageFile(fileId) {
    const { data } = await apiClient.delete(`/storage/${fileId}`);
    return data;
  },

  async getAuthStatus() {
    const { data } = await apiClient.get("/auth/status");
    return data;
  },

  async updateMfaPolicy(payload) {
    const { data } = await apiClient.put("/auth/mfa-policy", payload);
    return data;
  },

  async requestEmailOtp(email) {
    const { data } = await apiClient.post("/auth/otp/request", { email });
    return data;
  },

  async verifyEmailOtp(otpCode, sessionId) {
    const { data } = await apiClient.post("/auth/otp/verify", {
      otp_code: otpCode,
      session_id: sessionId || undefined,
    });
    return data;
  },

  async setupTotp(accountLabel) {
    const { data } = await apiClient.post("/auth/totp/setup", {
      account_label: accountLabel || undefined,
    });
    return data;
  },

  async verifyTotp(code, sessionId) {
    const { data } = await apiClient.post("/auth/totp/verify", {
      code,
      session_id: sessionId || undefined,
    });
    return data;
  },

  async createAuthSession({ deviceLabel = "Web Browser", authMethod = "basic" } = {}) {
    const { data } = await apiClient.post("/auth/sessions", {
      device_label: deviceLabel,
      auth_method: authMethod,
    });
    return data;
  },

  async listAuthSessions() {
    const { data } = await apiClient.get("/auth/sessions");
    return data;
  },

  async revokeAuthSession(sessionId) {
    const { data } = await apiClient.delete(`/auth/sessions/${sessionId}`);
    return data;
  },

  async logoutBackendSession() {
    const { data } = await apiClient.post("/auth/logout");
    return data;
  },

  async getSecurityActivity(eventType) {
    const params = eventType ? { event_type: eventType } : {};
    const { data } = await apiClient.get("/security/activity", { params });
    return data;
  },

  async getSecurityAnomalies(severity) {
    const params = severity ? { severity } : {};
    const { data } = await apiClient.get("/security/anomalies", { params });
    return data;
  },

  async getRiskSummary() {
    const { data } = await apiClient.get("/security/risk-summary");
    return data;
  },

  async analyzeSecurityActivity(payload = {}) {
    const { data } = await apiClient.post("/security/analyze", payload);
    return data;
  },

  async listNotifications(unreadOnly = false) {
    const { data } = await apiClient.get("/notifications", {
      params: unreadOnly ? { unread_only: true } : {},
    });
    return data;
  },

  async getUnreadNotificationCount() {
    const { data } = await apiClient.get("/notifications/unread-count");
    return data;
  },

  async getNotificationTelemetry() {
    const { data } = await apiClient.get("/notifications/telemetry");
    return data;
  },

  async markNotificationRead(notificationId) {
    const { data } = await apiClient.patch(`/notifications/${notificationId}/read`);
    return data;
  },

  async markAllNotificationsRead() {
    const { data } = await apiClient.post("/notifications/mark-all-read");
    return data;
  },

  async deleteNotification(notificationId) {
    const { data } = await apiClient.delete(`/notifications/${notificationId}`);
    return data;
  },
};
