import { pollTimeout, targetFetch } from './scanPolling';
const monitorIPPortScanStatus = async (scanId, onStatusUpdate, onComplete, onError) => {
  const API_BASE_URL = '/api';

  const checkStatus = async () => {
    try {
      const response = await targetFetch(`${API_BASE_URL}/ip-port-scan/status/${scanId}`);
      
      if (!response.ok) {
        throw new Error(`HTTP error! status: ${response.status}`);
      }

      const data = await response.json();

      if (onStatusUpdate) {
        onStatusUpdate(data);
      }

      switch (data.status) {
        case 'error':
          if (onError) {
            onError(data.error_message || 'Unknown error');
          }
          return; // Stop monitoring
        case 'pending':
        case 'running':
        case 'discovering_ips':
        case 'port_scanning':
          // Continue monitoring
          pollTimeout(checkStatus, 3000);
          break;
        default:
          // success, cancelled, interrupted: the run is over
          if (onComplete) {
            onComplete(data);
          }
      }
    } catch (error) {
      console.error('Error checking IP/Port scan status:', error);
      pollTimeout(checkStatus, 5000);
    }
  };

  checkStatus();
};

export default monitorIPPortScanStatus; 