import axios from "axios";
import { firebaseAuth } from "./firebase";

const baseURL = import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000/api/v1";

export const apiClient = axios.create({
  baseURL,
  timeout: 15000,
  headers: {
    "Content-Type": "application/json",
  },
});

apiClient.interceptors.request.use(async (config) => {
  if (firebaseAuth?.currentUser) {
    const token = await firebaseAuth.currentUser.getIdToken();
    config.headers.Authorization = `Bearer ${token}`;
  }
  const sessionId = window.sessionStorage.getItem("sv_session_id");
  if (sessionId) {
    config.headers["X-Vault-Session"] = sessionId;
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  async (error) => {
    const status = error?.response?.status;
    let serverMessage = error?.response?.data?.error?.message;
    if (!serverMessage && error?.response?.data instanceof Blob) {
      try {
        const text = await error.response.data.text();
        const parsed = JSON.parse(text);
        serverMessage = parsed?.error?.message;
      } catch {
        // Ignore malformed JSON blob
      }
    }
    if (status === 401) {
      window.sessionStorage.removeItem("sv_session_id");
      window.dispatchEvent(new CustomEvent("sv:session-expired"));
    }
    const message = serverMessage || error.message || "Unable to reach SecureVault-AI API.";
    return Promise.reject(new Error(message));
  }
);
