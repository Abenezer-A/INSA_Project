import React, { useState, useEffect } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { createScan, getTargetById } from '../services/api';

const NewScanPage = () => {
    const [target, setTarget] = useState(null);
    const [profile, setProfile] = useState('full');
    const [error, setError] = useState('');
    const [submitting, setSubmitting] = useState(false);
    const { targetId } = useParams();
    const navigate = useNavigate();

    useEffect(() => {
        const fetchTarget = async () => {
            try {
                const response = await getTargetById(targetId);
                setTarget(response.data);
            } catch (err) {
                setError('Failed to fetch target details.');
            }
        };
        fetchTarget();
    }, [targetId]);

    const handleSubmit = async (e) => {
        e.preventDefault();
        setSubmitting(true);
        setError('');
        try {
            const response = await createScan({ target_id: parseInt(targetId), profile });
            navigate(`/scans/${response.data.id}`);
        } catch (err) {
            setError(err.response?.data?.detail || 'Failed to start scan.');
        } finally {
            setSubmitting(false);
        }
    };
    
    if (!target) return <div>Loading target...</div>;

    return (
        <div className="max-w-2xl mx-auto bg-white p-8 rounded-lg shadow-md">
            <h1 className="text-2xl font-bold text-gray-900 mb-2">Start New Scan</h1>
            <p className="text-md text-gray-600 mb-6 break-all">
                Target: <span className="font-semibold">{target.url}</span>
            </p>
            {error && <div className="bg-red-100 text-red-700 p-3 rounded mb-4">{error}</div>}
            <form onSubmit={handleSubmit} className="space-y-6">
                <div>
                    <label htmlFor="profile" className="block text-sm font-medium text-gray-700">Scan Profile</label>
                    <select
                        id="profile"
                        value={profile}
                        onChange={(e) => setProfile(e.target.value)}
                        className="mt-1 block w-full px-3 py-2 border border-gray-300 bg-white rounded-md shadow-sm focus:outline-none focus:ring-indigo-500 focus:border-indigo-500"
                    >
                        <option value="full">Full Scan (All checks, active and passive)</option>
                        <option value="passive">Passive Scan (Safe checks only, e.g., headers)</option>
                        <option value="injection_only">Injection Only (Focus on SQLi, XSS, SSRF, etc.)</option>
                    </select>
                </div>
                <div>
                    <button
                        type="submit"
                        disabled={submitting}
                        className="w-full flex justify-center py-2 px-4 border border-transparent rounded-md shadow-sm text-sm font-medium text-white bg-indigo-600 hover:bg-indigo-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-indigo-500 disabled:bg-indigo-300"
                    >
                        {submitting ? 'Starting Scan...' : 'Start Scan'}
                    </button>
                </div>
            </form>
        </div>
    );
};

export default NewScanPage;