import React from 'react';

function makeBiIcon(biClass) {
  return function BootstrapIconAdapter({ size, color, className = '', style, ...rest }) {
    const mergedStyle = {
      ...(size !== undefined ? { fontSize: typeof size === 'number' ? `${size}px` : size } : null),
      ...(color !== undefined ? { color } : null),
      ...style,
    };
    return (
      <i
        className={`bi ${biClass}${className ? ` ${className}` : ''}`}
        style={Object.keys(mergedStyle).length > 0 ? mergedStyle : undefined}
        aria-hidden="true"
        {...rest}
      />
    );
  };
}

// Unified Bootstrap Icons mapping replacing react-icons/fa and react-icons/md across 21 files.
export const FaArrowLeft = makeBiIcon('bi-arrow-left');
export const FaCalendarAlt = makeBiIcon('bi-calendar-event');
export const FaCheck = makeBiIcon('bi-check-lg');
export const FaCheckCircle = makeBiIcon('bi-check-circle-fill');
export const FaChevronLeft = makeBiIcon('bi-chevron-left');
export const FaChevronRight = makeBiIcon('bi-chevron-right');
export const FaClock = makeBiIcon('bi-clock');
export const FaCogs = makeBiIcon('bi-gear-fill');
export const FaDatabase = makeBiIcon('bi-database-fill');
export const FaExclamationTriangle = makeBiIcon('bi-exclamation-triangle-fill');
export const FaFile = makeBiIcon('bi-file-earmark');
export const FaFileImport = makeBiIcon('bi-file-earmark-arrow-down');
export const FaFileUpload = makeBiIcon('bi-file-earmark-arrow-up');
export const FaKey = makeBiIcon('bi-key-fill');
export const FaLink = makeBiIcon('bi-link-45deg');
export const FaList = makeBiIcon('bi-list-ul');
export const FaPlug = makeBiIcon('bi-plug-fill');
export const FaPlus = makeBiIcon('bi-plus-lg');
export const FaRandom = makeBiIcon('bi-shuffle');
export const FaRocket = makeBiIcon('bi-rocket-takeoff-fill');
export const FaSearch = makeBiIcon('bi-search');
export const FaSearchPlus = makeBiIcon('bi-zoom-in');
export const FaSort = makeBiIcon('bi-arrow-down-up');
export const FaSortDown = makeBiIcon('bi-sort-down');
export const FaSortUp = makeBiIcon('bi-sort-up');
export const FaTicketAlt = makeBiIcon('bi-ticket-perforated-fill');
export const FaTimes = makeBiIcon('bi-x-lg');
export const FaTrash = makeBiIcon('bi-trash');
export const FaTrashAlt = makeBiIcon('bi-trash3');
export const FaUpload = makeBiIcon('bi-upload');
export const FaUsers = makeBiIcon('bi-people-fill');
export const FaVideo = makeBiIcon('bi-camera-video-fill');
export const MdCheckCircle = makeBiIcon('bi-check-circle-fill');
export const MdCloseFullscreen = makeBiIcon('bi-fullscreen-exit');
export const MdCopyAll = makeBiIcon('bi-clipboard');
export const MdWarning = makeBiIcon('bi-exclamation-triangle-fill');
export const MdZoomOutMap = makeBiIcon('bi-arrows-fullscreen');
