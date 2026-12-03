export const BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';

export const analyzeUrl = async (url, signal = null) => {
  try {
    const response = await fetch(`${BASE_URL}/api/analyze`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ url }),
      signal,
      credentials: 'include',
    });

    if (!response.ok) {
      let errorDetail = 'Unknown Error';
      try {
        const errorData = await response.json();
        errorDetail = errorData.detail || errorDetail;
      } catch (e) {
        // If JSON parsing fails, fallback to standard HTTP status messages
        errorDetail = response.statusText;
      }

      if (response.status === 400) {
        throw new Error(`Validation Error: ${errorDetail}`);
      } else if (response.status === 401) {
        window.dispatchEvent(new Event('auth:unauthorized'));
        throw new Error(`API Error (401): Not authenticated`);
      } else if (response.status === 500) {
        throw new Error(`Internal Service Error: The analysis service encountered a failure.`);
      } else {
        throw new Error(`API Error (${response.status}): ${errorDetail}`);
      }
    }

    const data = await response.json();
    return data;
  } catch (err) {
    if (err.name === 'AbortError') {
      throw err; // Re-throw to be handled gracefully by the component
    }
    // Convert TypeError (network errors) into user-friendly messages
    if (err instanceof TypeError && err.message.includes('fetch')) {
      throw new Error('Unable to connect to the analysis service. It may be offline.');
    }
    throw err;
  }
};

export const fetchAuditLogs = async (signal = null) => {
  try {
    const response = await fetch(`${BASE_URL}/api/logs`, { 
      signal,
      credentials: 'include',
    });
    if (!response.ok) {
      if (response.status === 401) {
        window.dispatchEvent(new Event('auth:unauthorized'));
      }
      throw new Error('Failed to fetch audit logs.');
    }
    const data = await response.json();
    return data;
  } catch (err) {
    if (err.name === 'AbortError') {
      throw err;
    }
    if (err instanceof TypeError && err.message.includes('fetch')) {
      throw new Error('Unable to connect to the analysis service.');
    }
    throw err;
  }
};

export const fetchMyHistory = async (signal = null) => {
  try {
    const response = await fetch(`${BASE_URL}/api/history/me`, { 
      signal,
      credentials: 'include',
    });
    if (!response.ok) {
      if (response.status === 401) {
        window.dispatchEvent(new Event('auth:unauthorized'));
      }
      throw new Error('Failed to fetch personal history.');
    }
    const data = await response.json();
    return data;
  } catch (err) {
    if (err.name === 'AbortError') {
      throw err;
    }
    if (err instanceof TypeError && err.message.includes('fetch')) {
      throw new Error('Unable to connect to the analysis service.');
    }
    throw err;
  }
};
