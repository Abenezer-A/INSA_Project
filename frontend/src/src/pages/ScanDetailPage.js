import React, { useState, useEffect, useCallback } from 'react';
import { useParams, Link } from 'react-router-dom';
import { getScanById } from '../services/api';
import { format } from 'date-fns';

const VulnerabilityCard = ({ vuln }) => {
    const [isOpen, setIsOpen] = useState(false);
    
    const severityStyles = {
        'Critical': 'bg-red-600',
        'High': 'bg-orange-500',
        'Medium': 'bg-yellow-500',
        'Low': 'bg-blue-500',
        'Info': 'bg-gray-500',
    };

    const copyToClipboard = () => {
        navigator.clipboard.writeText(vuln.poc);
        alert('PoC copied to clipboard!');
    };

    return (
        <div className="border border-gray-200 rounded-lg">
            <button
                onClick={() => setIsOpen(!isOpen)}
                className="w-full text-left p-4 bg-gray-50 hover:bg-gray-100 flex justify-between items-center"
            >
                <div>
                    <span className={`px-2 py-1 text-xs font-bold text-white rounded-full ${severityStyles[vuln.severity] || 'bg-gray-500'}`}>
                        {vuln.severity.toUpperCase()}
                    </span>
                    <span className="ml-4 font-semibold text-gray-800">{vuln.type}</span>
                </div>
                <span className="text-sm text-gray-600 break-all truncate ml-4">{vuln.url}</span>
            </button>
            {isOpen && (
                <div className="p-4 border-t border-gray-200 bg-white">
                    <div className="space-y-3">
                        <div>
                            <h4 className="text-sm font-bold text-gray-600">URL</h4>
                            <p className="text-sm text-gray-800 bg-gray-100 p-2 rounded break-all">{vuln.url}</p>
                        </div>
                        <div>
                            <h4 className="text-sm font-bold text-gray-600">Payload</h4>
                            <p className="text-sm text-gray-800 bg-gray-100 p-2 rounded break-all">{vuln.payload || 'N/A'}</p>
                        </div>
                        <div>
                            <h4 className="text-sm font-bold text-gray-600">Evidence</h4>
                            <p className="text-sm text-gray-800 bg-gray-100 p-2 rounded whitespace-pre-wrap">{vuln.evidence}</p>
                        </div>
                        {vuln.poc && (
                             <div>
                                <h4 className="text-sm font-bold text-gray-600">Proof of Concept (PoC)</h4>
                                <div className="relative">
                                    <pre className="text-sm text-gray-800 bg-gray-900 text-white p-3 rounded overflow-x-auto">
                                        <code>{vuln.poc}</code>
                                    </pre>
                                    <button onClick={copyToClipboard} className="absolute top-2 right-2 bg-gray-700 text-white px-2 py-1 text-xs rounded hover:bg-gray-600">
                                        Copy
                                    </button>
                                </div>
                            </div>
                        )}
                    </div>
                </div>
            )}
        </div>
    );
};


const ScanDetailPage = () => {
    const [scan, setScan] = useState(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);
    const { scanId } = useParams();

    const fetchScan = useCallback(async () => {
        try {
            const response = await getScanById(scanId);
            setScan(response.data);
            if (response.data.status === 'STARTED') {
                return true; // Still running
            }
            return false; // Finished
        } catch (err) {
            setError('Failed to fetch scan details.');
            return false;
        } finally {
            setLoading(false);
        }
    }, [scanId]);

    useEffect(() => {
        fetchScan();
        const interval = setInterval(async () => {
            const isRunning = await fetchScan();
            if (!isRunning) {
                clearInterval(interval);
            }
        }, 5000); // Poll every 5 seconds

        return () => clearInterval(interval);
    }, [fetchScan]);

    if (loading) return <div className="text-center mt-8">Loading scan details...</div>;
    if (error) return <div className="text-center mt-8 text-red-500">{error}</div>;
    if (!scan) return null;

    return (
        <div>
            <div className="mb-6">
                <Link to="/" className="text-indigo-600 hover:underline">&larr; Back to Dashboard</Link>
            </div>
            
            <div className="bg-white p-6 rounded-lg shadow-md mb-8">
                <h1 className="text-3xl font-bold text-gray-900">Scan #{scan.id}</h1>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-4 text-sm">
                    <div>
                        <span className="font-semibold text-gray-600">Target:</span>
                        <span className="ml-2 text-gray-800 break-all">{scan.target.url}</span>
                    </div>
                    <div>
                        <span className="font-semibold text-gray-600">Status:</span>
                        <span className={`ml-2 px-2 py-1 text-xs font-semibold rounded-full ${
                            scan.status === 'COMPLETED' ? 'bg-green-100 text-green-800' :
                            scan.status === 'FAILED' ? 'bg-red-100 text-red-800' :
                            'bg-yellow-100 text-yellow-800 animate-pulse'
                        }`}>
                            {scan.status}
                        </span>
                    </div>
                    <div>
                        <span className="font-semibold text-gray-600">Profile:</span>
                        <span className="ml-2 text-gray-800">{scan.profile}</span>
                    </div>
                    <div>
                        <span className="font-semibold text-gray-600">Started:</span>
                        <span className="ml-2 text-gray-800">{format(new Date(scan.created_at), 'MMM dd, yyyy - HH:mm:ss')}</span>
                    </div>
                    <div>
                        <span className="font-semibold text-gray-600">Completed:</span>
                        <span className="ml-2 text-gray-800">{scan.completed_at ? format(new Date(scan.completed_at), 'MMM dd, yyyy - HH:mm:ss') : 'N/A'}</span>
                    </div>
                </div>
            </div>

            <div>
                <h2 className="text-2xl font-bold text-gray-900 mb-4">Vulnerabilities Found ({scan.vulnerabilities.length})</h2>
                {scan.vulnerabilities.length > 0 ? (
                    <div className="space-y-2">
                        {scan.vulnerabilities
                            .sort((a, b) => ['Critical', 'High', 'Medium', 'Low', 'Info'].indexOf(a.severity) - ['Critical', 'High', 'Medium', 'Low', 'Info'].indexOf(b.severity))
                            .map(vuln => (
                                <VulnerabilityCard key={vuln.id} vuln={vuln} />
                        ))}
                    </div>
                ) : (
                    <div className="text-center py-8 bg-white rounded-lg shadow">
                        <p className="text-gray-500">{scan.status === 'COMPLETED' ? 'No vulnerabilities were found.' : 'Scan is running...'}</p>
                    </div>
                )}
            </div>
        </div>
    );
};

export default ScanDetailPage;