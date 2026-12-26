import React, { useRef, useState } from 'react';
import { Form } from 'react-bootstrap';
import { AppModal, Button, Callout, SegmentedControl } from '../components/ui';
import { getCSRFToken } from '../utils/authClient';
import { formatBytes } from '../utils/formatters';

function isValidUrl(str) {
  try {
    const parsed = new URL(str);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function uploadFileWithProgress(url, formData, onProgress) {
  return new Promise((resolve, reject) => {
    if (typeof XMLHttpRequest === 'undefined') {
      fetch(url, { method: 'POST', body: formData })
        .then(async (res) => {
          if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
          return res.json();
        })
        .then(resolve)
        .catch(reject);
      return;
    }

    const xhr = new XMLHttpRequest();
    xhr.open('POST', url);
    // The auth interceptor only patches window.fetch, so an XHR carries the token itself.
    const csrfToken = getCSRFToken();
    if (csrfToken) xhr.setRequestHeader('X-CSRF-Token', csrfToken);
    if (xhr.upload && typeof onProgress === 'function') {
      xhr.upload.onprogress = (evt) => {
        if (evt.lengthComputable && evt.total > 0) {
          onProgress(Math.round((evt.loaded / evt.total) * 100));
        }
      };
    }
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          resolve(JSON.parse(xhr.responseText || '{}'));
        } catch {
          resolve({});
        }
      } else {
        reject(new Error(xhr.responseText || `Import failed (HTTP ${xhr.status})`));
      }
    };
    xhr.onerror = () => reject(new Error('Network error while uploading file.'));
    xhr.send(formData);
  });
}

export default function ImportModal({
  show,
  handleClose,
  onHide,
  onSuccess,
  showBackButton = false,
  onBackClick = null,
}) {
  const closeFn = onHide || handleClose;

  const [importMethod, setImportMethod] = useState('file');
  const [selectedFile, setSelectedFile] = useState(null);
  const [importUrl, setImportUrl] = useState('');
  const [isImporting, setIsImporting] = useState(false);
  const [uploadPct, setUploadPct] = useState(null);
  const [importResult, setImportResult] = useState(null);
  const [error, setError] = useState('');
  const [isDragOver, setIsDragOver] = useState(false);
  const fileInputRef = useRef(null);

  const handleFileSelection = (file) => {
    setError('');
    setImportResult(null);
    if (!file) return;
    if (!file.name.endsWith('.rs0n')) {
      setError('Invalid file type. Select a .rs0n file.');
      setSelectedFile(null);
      return;
    }
    if (file.size > 2 * 1024 * 1024 * 1024) {
      setError('File is too large. Maximum size is 2 GB.');
      setSelectedFile(null);
      return;
    }
    setSelectedFile(file);
  };

  const handleReset = () => {
    setSelectedFile(null);
    setImportUrl('');
    setError('');
    setImportResult(null);
    setUploadPct(null);
    setIsDragOver(false);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const handleModalClose = () => {
    if (isImporting) return;
    handleReset();
    closeFn?.();
  };

  const handleImport = async () => {
    if (importMethod === 'file' && !selectedFile) {
      setError('Select a .rs0n file to import.');
      return;
    }
    if (importMethod === 'url' && !isValidUrl(importUrl.trim())) {
      setError('Enter a valid http:// or https:// URL.');
      return;
    }

    setIsImporting(true);
    setUploadPct(importMethod === 'file' ? 0 : null);
    setError('');
    setImportResult(null);

    try {
      let result;
      if (importMethod === 'file') {
        const formData = new FormData();
        formData.append('file', selectedFile);
        result = await uploadFileWithProgress('/api/api/database-import', formData, setUploadPct);
      } else {
        const response = await fetch('/api/api/database-import-url', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: importUrl.trim() }),
        });
        if (!response.ok) {
          throw new Error((await response.text()) || `HTTP ${response.status}`);
        }
        result = await response.json();
      }

      setImportResult(result);
      setSelectedFile(null);
      setImportUrl('');
      setUploadPct(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      onSuccess?.(result);
    } catch (err) {
      setError(`Import failed: ${err.message}`);
    } finally {
      setIsImporting(false);
      setUploadPct(null);
    }
  };

  const urlValid = importUrl.trim() ? isValidUrl(importUrl.trim()) : false;
  const canImport =
    !isImporting && (importMethod === 'file' ? Boolean(selectedFile) : urlValid);
  const footerMeta =
    importMethod === 'file' && selectedFile ? formatBytes(selectedFile.size) : 'Maximum 2 GB (.rs0n)';

  return (
    <AppModal
      show={show}
      onHide={handleModalClose}
      size="md"
      title="Import database"
      lead="Restore scope targets and scan records from an exported .rs0n archive."
      footerMeta={footerMeta}
      footerActions={
        <>
          <Button
            tier="primary"
            size="lg"
            busy={isImporting}
            busyLabel="Importing…"
            disabled={!canImport}
            onClick={handleImport}
          >
            Import database
          </Button>
          {showBackButton && onBackClick && (
            <Button tier="secondary" size="lg" disabled={isImporting} onClick={onBackClick}>
              Back
            </Button>
          )}
          <Button tier="link" size="lg" disabled={isImporting} onClick={handleModalClose}>
            Cancel
          </Button>
        </>
      }
    >
      <div className="af-form-stack">
        <SegmentedControl
          label="Import method"
          value={importMethod}
          onChange={(next) => {
            setImportMethod(next);
            setError('');
          }}
          options={[
            { value: 'file', label: 'Upload file' },
            { value: 'url', label: 'Import from URL' },
          ]}
        />

        {importResult && (
          <Callout tone="success" compact>
            <strong>Import complete.</strong> Imported {importResult.imported_scope_targets} scope
            targets across {importResult.imported_tables} tables ({importResult.total_records}{' '}
            records).
          </Callout>
        )}

        {importMethod === 'file' ? (
          <div className="af-a5-stack">
            <div
              role="button"
              tabIndex={0}
              className={`af-dropzone${isDragOver ? ' is-dragover' : ''}${selectedFile ? ' has-file' : ''}`}
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragOver(true);
              }}
              onDragLeave={(e) => {
                e.preventDefault();
                setIsDragOver(false);
              }}
              onDrop={(e) => {
                e.preventDefault();
                setIsDragOver(false);
                if (e.dataTransfer.files?.length > 0) {
                  handleFileSelection(e.dataTransfer.files[0]);
                }
              }}
              onClick={() => fileInputRef.current?.click()}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
            >
              <i
                className={`bi ${selectedFile ? 'bi-check-circle' : 'bi-upload'}`}
                style={{ fontSize: 'var(--font-size-20)' }}
                aria-hidden="true"
              />
              {selectedFile ? (
                <>
                  <strong>{selectedFile.name}</strong>
                  <div className="af-a5-inline">
                    <span className="af-a5-muted">{formatBytes(selectedFile.size)}</span>
                    <Button
                      tier="link"
                      size="sm"
                      disabled={isImporting}
                      onClick={(e) => {
                        e.stopPropagation();
                        handleReset();
                      }}
                    >
                      Clear
                    </Button>
                  </div>
                </>
              ) : (
                <>
                  <strong>
                    {isDragOver ? 'Drop your .rs0n file here' : 'Select or drag a .rs0n file'}
                  </strong>
                  <span className="af-a5-hint">
                    Merges exported targets and updates existing records on conflict.
                  </span>
                </>
              )}
            </div>

            <input
              ref={fileInputRef}
              type="file"
              accept=".rs0n"
              style={{ display: 'none' }}
              onChange={(e) => handleFileSelection(e.target.files?.[0] || null)}
            />

            {isImporting && uploadPct !== null && (
              <div className="af-a5-stack">
                <div className="af-a5-split-head af-a5-hint">
                  <span>{uploadPct < 100 ? 'Uploading archive\u2026' : 'Restoring database\u2026'}</span>
                  <span className="af-tabular">{uploadPct}%</span>
                </div>
                <div
                  className="af-progress-track"
                  role="progressbar"
                  aria-valuenow={uploadPct}
                  aria-valuemin={0}
                  aria-valuemax={100}
                >
                  <div className="af-progress-fill" style={{ width: `${uploadPct}%` }} />
                </div>
              </div>
            )}
          </div>
        ) : (
          <Form.Group controlId="af-import-url">
            <Form.Label className="af-a5-muted mb-1">Database file URL</Form.Label>
            <div className="af-a5-inline">
              <Form.Control
                type="url"
                style={{ flex: '1 1 16rem' }}
                placeholder="https://example.com/database.rs0n"
                value={importUrl}
                disabled={isImporting}
                isInvalid={Boolean(importUrl.trim()) && !urlValid}
                onChange={(e) => {
                  setImportUrl(e.target.value);
                  setError('');
                }}
              />
              {importUrl.trim() && (
                <Button tier="link" size="sm" disabled={isImporting} onClick={handleReset}>
                  Clear
                </Button>
              )}
            </div>
            <div className="af-a5-hint mt-1">
              Must point to a publicly accessible .rs0n archive (maximum 2 GB).
            </div>
          </Form.Group>
        )}

        {error && <Callout tone="danger" compact>{error}</Callout>}
      </div>
    </AppModal>
  );
}
