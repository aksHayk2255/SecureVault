import { useCallback, useEffect, useRef, useState } from "react";
import {
  Download,
  Eye,
  FileLock2,
  Loader2,
  Lock,
  RotateCcw,
  Search,
  ShieldAlert,
  Trash2,
  UploadCloud,
  X,
} from "lucide-react";
import { EmptyState } from "../components/EmptyState";
import { LoadingSkeleton } from "../components/LoadingSkeleton";
import { StatusBadge } from "../components/StatusBadge";
import { useToast } from "../hooks/useToast";
import { vaultService } from "../services/vaultService";

function formatFileSize(bytes) {
  if (!bytes) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function mapSensitivityToBadgeStatus(level) {
  switch (level) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
      return "warning";
    case "MEDIUM":
      return "info";
    default:
      return "healthy";
  }
}

function mapEncryptedRecordToRow(meta) {
  return {
    id: meta.file_id,
    fileId: meta.file_id,
    name: meta.original_filename,
    encryptedFilename: meta.encrypted_filename,
    sizeBytes: meta.file_size,
    storageSize: meta.storage_size || meta.encrypted_size,
    sizeLabel: formatFileSize(meta.file_size),
    algorithm: meta.algorithm_used,
    uploadedAt: meta.encryption_timestamp.replace("T", " ").slice(0, 16) + " UTC",
    lastAccessedLabel: meta.last_accessed
      ? meta.last_accessed.replace("T", " ").slice(0, 16) + " UTC"
      : "Never",
    accessCount: meta.access_count || 0,
    storageStatus: meta.storage_status || "active",
    quarantineReason: meta.quarantine_reason,
    rawMetadata: meta,
  };
}

const BLOCKED_EXTENSIONS = new Set([
  "exe", "bat", "cmd", "com", "msi", "msp", "scr", "pif",
  "vbs", "vbe", "ps1", "psm1", "sh", "bash", "zsh", "dll", "so", "dylib",
]);
const DEFAULT_MAX_UPLOAD_MB = 50;

export function FileManagementPage() {
  const { showToast } = useToast();
  const fileInputRef = useRef(null);

  const [files, setFiles] = useState([]);
  const [storageOverview, setStorageOverview] = useState(null);
  const [loadingFiles, setLoadingFiles] = useState(true);
  const [backendOffline, setBackendOffline] = useState(false);

  const [searchQuery, setSearchQuery] = useState("");
  const [isDragging, setIsDragging] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [encrypting, setEncrypting] = useState(false);
  const [busyFileId, setBusyFileId] = useState("");
  const [intendedForSharing, setIntendedForSharing] = useState(false);

  const [pendingFile, setPendingFile] = useState(null);
  const [latestAnalysis, setLatestAnalysis] = useState(null);
  const [latestRecommendation, setLatestRecommendation] = useState(null);
  const [inspectedMetadata, setInspectedMetadata] = useState(null);

  const refreshStorageState = useCallback(async () => {
    setLoadingFiles(true);
    try {
      const [filesRes, overviewRes] = await Promise.all([
        vaultService.listStorageFiles(),
        vaultService.getStorageOverview(),
      ]);
      const liveRows = (filesRes.files || []).map(mapEncryptedRecordToRow);
      setStorageOverview(overviewRes);
      setFiles(liveRows);
      setBackendOffline(false);
    } catch {
      setBackendOffline(true);
      setFiles([]);
      setStorageOverview(null);
    } finally {
      setLoadingFiles(false);
    }
  }, []);

  useEffect(() => {
    refreshStorageState();
  }, [refreshStorageState]);

  const filteredFiles = files.filter(
    (file) =>
      file.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      file.algorithm.toLowerCase().includes(searchQuery.toLowerCase())
  );

  async function analyzeSelectedFiles(fileList) {
    const incoming = Array.from(fileList || []);
    if (!incoming.length) return;

    const targetFile = incoming[0];
    const ext = targetFile.name.includes(".")
      ? targetFile.name.split(".").pop().toLowerCase()
      : "";
    if (targetFile.size === 0) {
      showToast({
        title: "Empty file",
        message: "Empty 0-byte files cannot be encrypted.",
        variant: "warning",
      });
      return;
    }
    if (BLOCKED_EXTENSIONS.has(ext)) {
      showToast({
        title: "File blocked",
        message: `Executable '.${ext}' files are not allowed.`,
        variant: "error",
      });
      return;
    }
    if (targetFile.size > DEFAULT_MAX_UPLOAD_MB * 1024 * 1024) {
      showToast({
        title: "File too large",
        message: `Maximum upload size is ${DEFAULT_MAX_UPLOAD_MB} MB.`,
        variant: "error",
      });
      return;
    }

    setAnalyzing(true);
    try {
      const analysisResponse = await vaultService.analyzeFile(targetFile);
      const analysis = analysisResponse.analysis;
      setLatestAnalysis(analysisResponse);

      const recommendation = await vaultService.recommendEncryptionFromAnalysis(analysis, {
        intendedForSharing,
      });
      setLatestRecommendation(recommendation);
      setPendingFile(targetFile);

      showToast({
        title: "File ready",
        message: `${analysis.sanitized_filename} analyzed. Recommended: ${recommendation.recommended_algorithm}.`,
        variant: "info",
      });
    } catch (err) {
      setPendingFile(null);
      setLatestAnalysis(null);
      setLatestRecommendation(null);
      showToast({
        title: "Analysis failed",
        message: err.message || "Unable to analyze selected file.",
        variant: "error",
      });
    } finally {
      setAnalyzing(false);
    }
  }

  async function handleConfirmEncryption() {
    if (!pendingFile) return;

    setEncrypting(true);
    try {
      const encryptedResponse = await vaultService.encryptFile(pendingFile, {
        intendedForSharing,
      });
      setPendingFile(null);
      setLatestAnalysis(null);
      setLatestRecommendation(null);
      await refreshStorageState();

      showToast({
        title: "File encrypted",
        message: `${encryptedResponse.metadata.original_filename} saved with ${encryptedResponse.metadata.algorithm_used}.`,
        variant: "success",
      });
    } catch (err) {
      showToast({
        title: "Encryption failed",
        message: err.message || "Ensure VAULT_MASTER_KEY is configured in backend/.env.",
        variant: "error",
      });
    } finally {
      setEncrypting(false);
    }
  }

  function handleClearPending() {
    setPendingFile(null);
    setLatestAnalysis(null);
    setLatestRecommendation(null);
  }

  function handleDrop(event) {
    event.preventDefault();
    setIsDragging(false);
    analyzeSelectedFiles(event.dataTransfer?.files);
  }

  async function handleDecryptAndDownload(file) {
    setBusyFileId(file.fileId);
    try {
      const blob = await vaultService.decryptAndDownloadFile(file.fileId);
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = file.name;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
      await refreshStorageState();

      showToast({
        title: "Download ready",
        message: `${file.name} verified and decrypted.`,
        variant: "success",
      });
    } catch (err) {
      showToast({
        title: "Decryption failed",
        message: err.message || "Unable to decrypt file.",
        variant: "error",
      });
    } finally {
      setBusyFileId("");
    }
  }

  async function handleQuarantine(file) {
    setBusyFileId(file.fileId);
    try {
      await vaultService.quarantineStorageFile(
        file.fileId,
        "Quarantined by user in My Files"
      );
      await refreshStorageState();
      showToast({
        title: "File quarantined",
        message: `${file.name} is blocked from decryption until restored.`,
        variant: "warning",
      });
    } catch (err) {
      showToast({
        title: "Quarantine failed",
        message: err.message || "Unable to quarantine file.",
        variant: "error",
      });
    } finally {
      setBusyFileId("");
    }
  }

  async function handleRestore(file) {
    setBusyFileId(file.fileId);
    try {
      await vaultService.restoreStorageFile(file.fileId);
      await refreshStorageState();
      showToast({
        title: "File restored",
        message: `${file.name} passed integrity verification and is active again.`,
        variant: "success",
      });
    } catch (err) {
      showToast({
        title: "Restore failed",
        message: err.message || "Unable to restore file.",
        variant: "error",
      });
    } finally {
      setBusyFileId("");
    }
  }

  async function handleDelete(file) {
    setBusyFileId(file.fileId);
    try {
      await vaultService.deleteStorageFile(file.fileId);
      if (inspectedMetadata?.file_id === file.fileId) {
        setInspectedMetadata(null);
      }
      await refreshStorageState();
      showToast({
        title: "File deleted",
        message: `${file.name} was permanently removed.`,
        variant: "info",
      });
    } catch (err) {
      showToast({
        title: "Delete failed",
        message: err.message || "Unable to delete file.",
        variant: "error",
      });
    } finally {
      setBusyFileId("");
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">My Files</h1>
          <p className="mt-1 text-sm text-slate-400">Secure file storage.</p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={intendedForSharing}
              onChange={(e) => setIntendedForSharing(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 text-cyan-500"
            />
            Intended for sharing
          </label>

          <input
            ref={fileInputRef}
            type="file"
            className="hidden"
            onChange={(e) => {
              analyzeSelectedFiles(e.target.files);
              e.target.value = "";
            }}
          />
          <button
            type="button"
            disabled={analyzing || encrypting}
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-medium text-white transition hover:bg-cyan-500 disabled:opacity-60"
          >
            {analyzing ? <Loader2 className="h-4 w-4 animate-spin" /> : <UploadCloud className="h-4 w-4" />}
            {analyzing ? "Analyzing..." : "Upload file"}
          </button>
        </div>
      </div>

      {backendOffline && !loadingFiles && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          Backend server is unreachable. Start the API server to upload, encrypt, or download files.
        </div>
      )}

      {/* Upload Dropzone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
        onClick={() => !analyzing && !encrypting && fileInputRef.current?.click()}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (!analyzing && !encrypting && (e.key === "Enter" || e.key === " ")) fileInputRef.current?.click();
        }}
        className={`glass-panel flex cursor-pointer flex-col items-center justify-center border border-dashed px-6 py-8 text-center transition ${
          isDragging ? "border-cyan-400 bg-slate-900" : "border-slate-700 hover:border-slate-600"
        }`}
      >
        {analyzing ? (
          <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
        ) : (
          <UploadCloud className="h-5 w-5 text-slate-400" />
        )}
        <p className="mt-2.5 text-sm font-medium text-slate-200">
          {analyzing ? "Analyzing file..." : "Drop a file here, or click to browse"}
        </p>
        <p className="mt-1 text-xs text-slate-400">
          Files are analyzed and recommended for encryption before being stored.
        </p>
      </div>

      {/* Analysis & Encryption Confirmation */}
      {latestAnalysis?.analysis && latestRecommendation && (
        <section className="glass-panel p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-100">Analysis &amp; encryption summary</h2>
            <div className="flex items-center gap-2">
              <StatusBadge
                status={mapSensitivityToBadgeStatus(latestAnalysis.analysis.sensitivity_level)}
                label={`${latestAnalysis.analysis.sensitivity_level} sensitivity`}
              />
              <button
                type="button"
                onClick={handleClearPending}
                className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                aria-label="Cancel upload"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
              <p className="text-slate-400">File name</p>
              <p className="mt-1 truncate font-medium text-slate-100" title={latestAnalysis.analysis.original_filename}>
                {latestAnalysis.analysis.sanitized_filename}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
              <p className="text-slate-400">Size &amp; type</p>
              <p className="mt-1 font-medium text-slate-100">
                {formatFileSize(latestAnalysis.analysis.file_size)} · {latestAnalysis.analysis.file_category}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
              <p className="text-slate-400">Recommended cipher</p>
              <p className="mt-1 font-mono font-medium text-cyan-300">
                {latestRecommendation.recommended_algorithm}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
              <p className="text-slate-400">MIME type</p>
              <p className="mt-1 truncate font-mono text-slate-300">{latestAnalysis.analysis.mime_type}</p>
            </div>
          </div>

          <p className="text-xs text-slate-400">{latestRecommendation.selection_reason}</p>

          {pendingFile && (
            <div className="flex flex-wrap items-center justify-end gap-2 border-t border-slate-800 pt-3">
              <button
                type="button"
                disabled={encrypting}
                onClick={handleClearPending}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={encrypting}
                onClick={handleConfirmEncryption}
                className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-medium text-white transition hover:bg-cyan-500 disabled:opacity-60"
              >
                {encrypting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Lock className="h-3.5 w-3.5" />}
                {encrypting ? "Encrypting..." : "Confirm & encrypt"}
              </button>
            </div>
          )}
        </section>
      )}

      {/* File Metadata Details Drawer */}
      {inspectedMetadata && (
        <section className="glass-panel p-4 text-xs space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-slate-100">
              File details: {inspectedMetadata.original_filename}
            </span>
            <button
              type="button"
              onClick={() => setInspectedMetadata(null)}
              className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              aria-label="Close file details"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <p className="text-slate-400">File ID</p>
              <p className="mt-0.5 font-mono text-slate-200">{inspectedMetadata.file_id}</p>
            </div>
            <div>
              <p className="text-slate-400">Status</p>
              <p className="mt-0.5 capitalize text-slate-200">{inspectedMetadata.storage_status}</p>
            </div>
            <div>
              <p className="text-slate-400">Downloads</p>
              <p className="mt-0.5 text-slate-200">{inspectedMetadata.access_count}</p>
            </div>
            <div>
              <p className="text-slate-400">SHA-256 checksum</p>
              <p className="mt-0.5 truncate font-mono text-slate-300" title={inspectedMetadata.ciphertext_sha256}>
                {inspectedMetadata.ciphertext_sha256}
              </p>
            </div>
          </div>
          {inspectedMetadata.quarantine_reason && (
            <p className="text-amber-300">Quarantine note: {inspectedMetadata.quarantine_reason}</p>
          )}
        </section>
      )}

      {/* Search & Storage Summary */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative w-full max-w-xs">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search files..."
            className="w-full rounded-lg border border-slate-700 bg-slate-900 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <span className="text-xs text-slate-400">
          {storageOverview
            ? `${storageOverview.total_files} encrypted file(s) · ${formatFileSize(storageOverview.total_encrypted_storage_bytes)} used`
            : `${filteredFiles.length} file(s)`}
        </span>
      </div>

      {/* Encrypted File Table */}
      {loadingFiles ? (
        <LoadingSkeleton rows={4} />
      ) : filteredFiles.length === 0 ? (
        <EmptyState
          icon={FileLock2}
          title={searchQuery ? "No matching files" : "No encrypted files yet"}
          description={
            searchQuery
              ? "Try a different search term or clear the filter."
              : "Upload a file above to encrypt and store it in your vault."
          }
          action={
            searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery("")}
                className="rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700"
              >
                Clear search
              </button>
            )
          }
        />
      ) : (
        <div className="glass-panel overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-900/80 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">File name</th>
                  <th className="px-4 py-3">Size</th>
                  <th className="px-4 py-3">Encryption</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Uploaded</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {filteredFiles.map((file) => {
                  const isBusy = busyFileId === file.fileId;
                  const isQuarantined = file.storageStatus === "quarantined";
                  return (
                    <tr key={file.id} className="hover:bg-slate-800/35">
                      <td className="px-4 py-3 font-medium text-slate-100">{file.name}</td>
                      <td className="px-4 py-3 text-slate-300">{file.sizeLabel}</td>
                      <td className="px-4 py-3 font-mono text-slate-300">{file.algorithm}</td>
                      <td className="px-4 py-3">
                        <StatusBadge
                          status={isQuarantined ? "warning" : "ok"}
                          label={isQuarantined ? "Quarantined" : "Active"}
                        />
                      </td>
                      <td className="px-4 py-3 text-slate-400">{file.uploadedAt}</td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setInspectedMetadata(file.rawMetadata)}
                            className="rounded-md border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:bg-slate-800"
                            aria-label={`Details for ${file.name}`}
                            title="Details"
                          >
                            <Eye className="h-3.5 w-3.5" />
                          </button>

                          <button
                            type="button"
                            disabled={isBusy || isQuarantined}
                            onClick={() => handleDecryptAndDownload(file)}
                            className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-[11px] font-medium text-slate-200 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45"
                            aria-label={`Decrypt and download ${file.name}`}
                            title={isQuarantined ? "Restore file before downloading" : "Decrypt & download"}
                          >
                            {isBusy ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <Download className="h-3.5 w-3.5" />
                            )}
                            Download
                          </button>

                          {!isQuarantined ? (
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => handleQuarantine(file)}
                              className="rounded-md border border-slate-700 bg-slate-900 p-1.5 text-amber-300 hover:bg-slate-800 disabled:opacity-45"
                              aria-label={`Quarantine ${file.name}`}
                              title="Quarantine"
                            >
                              <ShieldAlert className="h-3.5 w-3.5" />
                            </button>
                          ) : (
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => handleRestore(file)}
                              className="rounded-md border border-slate-700 bg-slate-900 p-1.5 text-emerald-300 hover:bg-slate-800 disabled:opacity-45"
                              aria-label={`Restore ${file.name}`}
                              title="Restore"
                            >
                              <RotateCcw className="h-3.5 w-3.5" />
                            </button>
                          )}

                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => handleDelete(file)}
                            className="rounded-md border border-slate-700 bg-slate-900 p-1.5 text-rose-400 hover:bg-slate-800 disabled:opacity-45"
                            aria-label={`Delete ${file.name}`}
                            title="Delete"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
