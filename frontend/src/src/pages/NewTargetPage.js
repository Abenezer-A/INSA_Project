import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { createTarget } from '../services/api';

const NewTargetPage = () => {
  const [url, setUrl] = useState('');
  const [verifySsl, setVerifySsl] = useState(true);
  const [authMethod, setAuthMethod] = useState('none');
  const [authToken, setAuthToken] = useState('');
  const [cookieName, setCookieName] = useState('');
  const [cookieValue, setCookieValue] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const navigate = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setError('');

    let auth_credentials = null;
    if (authMethod === 'bearer') {
        auth_credentials = { token: authToken };
    } else if (authMethod === 'cookie') {
        auth_credentials = { name: cookieName, value: cookieValue };
    }

    try {
      await createTarget({
        url,
        verify_ssl: verifySsl,
        auth_method: authMethod === 'none' ? null : authMethod,
        auth_credentials,
      });
      navigate('/');
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to create target.');
      console.error(err);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="max-w-2xl mx-auto bg-white p-8 rounded-lg shadow-md">
      <h1 className="text-2xl font-bold text-gray-900 mb-6">Create New Target</h1>
      {error && <div className="bg-red-100 text-red-700 p-3 rounded mb-4">{error}</div>}
      <form onSubmit={handleSubmit} className="space-y-6">
        <div>
          <label htmlFor="url" className="block text-sm font-medium text-gray-700">Target URL</label>
          <input
            type="url"
            id="url"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            required
            placeholder="https://example.com"
            className="mt-1 block w-full px-3 py-2 border border-gray-300 rounded-md shadow-sm focus:outline-none focus:ring-indigo-500 focus:border-indigo-500"
          />
        </div>
        <div className="flex items-center">
            <input
                id="verifySsl"
                type="checkbox"
                checked={verifySsl}
                onChange={(e) => setVerifySsl(e.target.checked)}
                className="h-4 w-4 text-indigo-600 border-gray-300 rounded focus:ring-indigo-500"
            />
            <label htmlFor="verifySsl" className="ml-2 block text-sm text-gray-900">Verify SSL Certificate</label>
        </div>
        <div>
          <label htmlFor="authMethod" className="block text-sm font-medium text-gray-700">Authentication Method</label>
          <select
            id="authMethod"
            value={authMethod}
            onChange={(e) => setAuthMethod(e.target.value)}
            className="mt-1 block w-full px-3 py-2 border border-gray-300 bg-white rounded-md shadow-sm focus:outline-none focus:ring-indigo-500 focus:border-indigo-500"
          >
            <option value="none">None</option>
            <option value="bearer">Bearer Token</option>
            <option value="cookie">Session Cookie</option>
          </select>
        </div>

        {authMethod === 'bearer' && (
          <div>
            <label htmlFor="authToken" className="block text-sm font-medium text-gray-700">Bearer Token</label>
            <input
              type="text"
              id="authToken"
              value={authToken}
              onChange={(e) => setAuthToken(e.target.value)}
              placeholder="Your API token"
              className="mt-1 block w-full px-3 py-2 border border-gray-300 rounded-md shadow-sm focus:outline-none focus:ring-indigo-500 focus:border-indigo-500"
            />
          </div>
        )}

        {authMethod === 'cookie' && (
          <div className="space-y-4">
            <div>
              <label htmlFor="cookieName" className="block text-sm font-medium text-gray-700">Cookie Name</label>
              <input
                type="text"
                id="cookieName"
                value={cookieName}
                onChange={(e) => setCookieName(e.target.value)}
                placeholder="e.g., sessionid"
                className="mt-1 block w-full px-3 py-2 border border-gray-300 rounded-md shadow-sm focus:outline-none focus:ring-indigo-500 focus:border-indigo-500"
              />
            </div>
            <div>
              <label htmlFor="cookieValue" className="block text-sm font-medium text-gray-700">Cookie Value</label>
              <input
                type="text"
                id="cookieValue"
                value={cookieValue}
                onChange={(e) => setCookieValue(e.target.value)}
                placeholder="Your session cookie value"
                className="mt-1 block w-full px-3 py-2 border border-gray-300 rounded-md shadow-sm focus:outline-none focus:ring-indigo-500 focus:border-indigo-500"
              />
            </div>
          </div>
        )}
        
        <div>
          <button
            type="submit"
            disabled={submitting}
            className="w-full flex justify-center py-2 px-4 border border-transparent rounded-md shadow-sm text-sm font-medium text-white bg-indigo-600 hover:bg-indigo-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-indigo-500 disabled:bg-indigo-300"
          >
            {submitting ? 'Saving...' : 'Save Target'}
          </button>
        </div>
      </form>
    </div>
  );
};

export default NewTargetPage;