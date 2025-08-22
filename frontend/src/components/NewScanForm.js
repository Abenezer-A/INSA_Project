import React, { useState } from 'react';

function NewScanForm({ onScanInitiated }) {
  const [url, setUrl] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [message, setMessage] = useState({ text: '', type: '' });

  const handleStartScan = async (e) => {
    e.preventDefault();
    if (!url) {
      setMessage({ text: 'Please enter a valid URL.', type: 'error' });
      return;
    }

    setIsLoading(true);
    setMessage({ text: 'Submitting target...', type: 'info' });

    try {
      // Step 1: Create the target to get an ID
      const targetRes = await fetch('/api/v1/targets/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url }),
      });

      if (targetRes.status !== 201 && targetRes.status !== 409) {
        throw new Error('Could not create or find target.');
      }
      
      const target = await targetRes.json();
      const targetId = target.id || target.detail.match(/ID (\d+)/)[1]; // Handle 409 conflict response

      // Step 2: Start the scan with the new target ID
      setMessage({ text: `Target confirmed (ID: ${targetId}). Initiating scan...`, type: 'info' });
      const scanRes = await fetch('/api/v1/scans/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target_id: parseInt(targetId) }),
      });

      if (scanRes.status !== 202) {
        throw new Error('API did not accept the scan request.');
      }

      setMessage({ text: `Scan successfully initiated for ${url}.`, type: 'success' });
      setUrl('');
      if (onScanInitiated) onScanInitiated(); // Callback to refresh parent component's data

    } catch (error) {
      setMessage({ text: `Error: ${error.message}`, type: 'error' });
    } finally {
      setIsLoading(false);
    }
  };

  const messageColor = {
    info: 'text-gray-600',
    success: 'text-green-600',
    error: 'text-red-600',
  };

  return (
    <div className="bg-white p-6 rounded-lg shadow-md w-full max-w-3xl mx-auto">
      <form onSubmit={handleStartScan}>
        <label htmlFor="url" className="block text-lg font-medium text-gray-800 mb-2">
          Start a New Scan
        </label>
        <div className="mt-1 flex rounded-md shadow-sm">
          <input
            type="url"
            name="url"
            id="url"
            required
            className="flex-1 block w-full rounded-none rounded-l-md border-gray-300 focus:ring-blue-500 focus:border-blue-500 sm:text-sm p-3 disabled:bg-gray-100"
            placeholder="https://example.com"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            disabled={isLoading}
          />
          <button
            type="submit"
            className="inline-flex items-center px-8 py-3 border border-transparent text-base font-medium rounded-r-md text-white bg-blue-600 hover:bg-blue-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500 disabled:bg-blue-300"
            disabled={isLoading}
          >
            {isLoading ? 'Scanning...' : 'Scan'}
          </button>
        </div>
      </form>
      {message.text && (
        <p className={`mt-4 text-sm ${messageColor[message.type]}`}>{message.text}</p>
      )}
    </div>
  );
}

export default NewScanForm;