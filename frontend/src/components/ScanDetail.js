import React, { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import axios from 'axios';

// A helper function to format dates
const formatDate = (dateString) => {
    if (!dateString) return 'N/A';
    return new Date(dateString).toLocaleString();
};

// A helper function to determine severity color
const getSeverityClass = (severity) => {
    switch (severity.toLowerCase()) {
        case 'critical':
            return 'bg-red-700 text-white';
        case 'high':
            return 'bg-red-500 text-white';
        case 'medium':
            return 'bg-yellow-500 text-black';
        case 'low':
            return 'bg-blue-500 text-white';
        default:
            return 'bg-gray-400 text-black';
    }
};

function ScanDetailPage() {
    const { scanId } = useParams();
    const [scan, setScan] = useState(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');

    useEffect(() => {
        let isMounted = true; // Flag to prevent state updates on unmounted component

        const fetchScanDetails = async () => {
            try {
                if (!isMounted) return;
                setLoading(true);
                const response = await axios.get(`/api/v1/scans/${scanId}`);
                if (isMounted) {
                    setScan(response.data);
                    setError('');
                }
            } catch (err) {
                console.error("Error fetching scan details:", err);
                if (isMounted) {
                    setError(`Failed to fetch details for scan #${scanId}. It might not exist or there was a server error.`);
                }
            } finally {
                if (isMounted) {
                    setLoading(false);
                }
            }
        };

        fetchScanDetails();

        // Set up polling to refresh scan data periodically if it's in progress
        const interval = setInterval(() => {
            // Check scan status before fetching again
            setScan(currentScan => {
                if (currentScan && currentScan.status === 'STARTED') {
                    fetchScanDetails();
                }
                return currentScan;
            });
        }, 5000);

        // Cleanup on component unmount
        return () => {
            isMounted = false;
            clearInterval(interval);
        };
    }, [scanId]);

    if (loading) {
        return <div className="text-center p-8">Loading scan details...</div>;
    }

    if (error) {
        return <div className="text-center p-8 text-red-500 bg-red-100 border border-red-400 rounded">{error}</div>;
    }

    // This check prevents the error: "can't access property 'url' of undefined"
    if (!scan) {
        return <div className="text-center p-8">No scan data available.</div>;
    }

    return (
        <div className="container mx-auto p-4 md:p-8">
            <Link to="/" className="text-blue-600 hover:underline mb-6 inline-block">&larr; Back to Dashboard</Link>
            
            {/* Scan Summary Card */}
            <div className="bg-white shadow-md rounded-lg mb-8">
                <div className="p-4 border-b">
                    <h1 className="text-2xl font-bold text-gray-800">Scan Report #{scan.id}</h1>
                </div>
                <div className="p-4 grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div>
                        <h3 className="font-semibold text-gray-600">Target URL</h3>
                        {/* Safe access to scan.target.url */}
                        <a href={scan.target.url} target="_blank" rel="noopener noreferrer" className="text-blue-600 hover:underline">{scan.target.url}</a>
                    </div>
                    <div>
                        <h3 className="font-semibold text-gray-600">Scan Profile</h3>
                        <p className="capitalize">{scan.profile.replace('_', ' ')}</p>
                    </div>
                    <div>
                        <h3 className="font-semibold text-gray-600">Status</h3>
                        <p className={`font-bold ${scan.status === 'COMPLETED' ? 'text-green-600' : (scan.status === 'FAILED' ? 'text-red-600' : 'text-yellow-600')}`}>
                            {scan.status}
                        </p>
                    </div>
                    <div>
                        <h3 className="font-semibold text-gray-600">Started At</h3>
                        <p>{formatDate(scan.created_at)}</p>
                    </div>
                    <div>
                        <h3 className="font-semibold text-gray-600">Completed At</h3>
                        <p>{formatDate(scan.completed_at)}</p>
                    </div>
                    <div>
                        <h3 className="font-semibold text-gray-600">Vulnerabilities Found</h3>
                        <p className="font-bold text-xl">{scan.vulnerabilities.length}</p>
                    </div>
                </div>
            </div>

            {/* Vulnerabilities List */}
            <div className="bg-white shadow-md rounded-lg">
                <div className="p-4 border-b">
                    <h2 className="text-xl font-semibold">Findings</h2>
                </div>
                {scan.vulnerabilities.length > 0 ? (
                    <ul className="divide-y divide-gray-200">
                        {scan.vulnerabilities.map(vuln => (
                            <li key={vuln.id} className="p-4">
                                <div className="flex justify-between items-start">
                                    <h3 className="font-bold text-lg">{vuln.type}</h3>
                                    <span className={`px-2 py-1 text-xs font-bold rounded-full ${getSeverityClass(vuln.severity)}`}>
                                        {vuln.severity}
                                    </span>
                                </div>
                                <p className="text-sm text-gray-600 mt-1"><strong>URL:</strong> <span className="font-mono bg-gray-100 p-1 rounded">{vuln.url}</span></p>
                                {vuln.evidence && <p className="text-sm text-gray-600 mt-1"><strong>Evidence:</strong> {vuln.evidence}</p>}
                                {vuln.poc && (
                                    <div className="mt-2">
                                        <p className="text-sm font-semibold text-gray-700">Proof of Concept:</p>
                                        <pre className="bg-gray-800 text-white text-sm p-3 rounded-md overflow-x-auto">
                                            <code>{vuln.poc}</code>
                                        </pre>
                                    </div>
                                )}
                            </li>
                        ))}
                    </ul>
                ) : (
                    <p className="p-4 text-gray-500">
                        {scan.status === 'COMPLETED' ? 'No vulnerabilities were found.' : 'Scan is running or has not yet found any vulnerabilities.'}
                    </p>
                )}
            </div>
        </div>
    );
}

export default ScanDetailPage;