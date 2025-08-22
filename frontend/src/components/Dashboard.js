import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { Link } from 'react-router-dom';

function Dashboard() {
    const [targets, setTargets] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');

    // Function to fetch all targets from the API
    const fetchTargets = async () => {
        try {
            const response = await axios.get('/api/v1/targets/');
            setTargets(response.data);
            setError('');
        } catch (err) {
            console.error("Error fetching targets:", err);
            setError('Failed to fetch targets. Please ensure the backend is running.');
        } finally {
            setLoading(false);
        }
    };

    // useEffect hook to fetch targets when the component mounts
    useEffect(() => {
        fetchTargets();
    }, []);

    // Function to handle the deletion of a target
    const handleDeleteTarget = async (targetId) => {
        // Confirm before deleting
        if (window.confirm('Are you sure you want to delete this target and all its associated scans?')) {
            try {
                // Make the DELETE request to the backend API
                await axios.delete(`/api/v1/targets/${targetId}`);
                
                // Update the UI by filtering out the deleted target
                setTargets(targets.filter(target => target.id !== targetId));

            } catch (err) {
                console.error("Error deleting target:", err);
                setError(`Failed to delete target with ID ${targetId}.`);
            }
        }
    };

    if (loading) {
        return <div className="text-center p-8">Loading targets...</div>;
    }

    if (error) {
        return <div className="text-center p-8 text-red-500 bg-red-100 border border-red-400 rounded">{error}</div>;
    }

    return (
        <div className="container mx-auto p-4 md:p-8">
            <div className="flex justify-between items-center mb-6">
                <h1 className="text-3xl font-bold text-gray-800">Dashboard</h1>
                <Link to="/new-scan" className="bg-blue-600 text-white font-semibold py-2 px-4 rounded-lg hover:bg-blue-700 transition duration-300">
                    + New Scan
                </Link>
            </div>

            <div className="bg-white shadow-md rounded-lg overflow-hidden">
                <div className="p-4 border-b">
                    <h2 className="text-xl font-semibold">Targets</h2>
                </div>
                {targets.length > 0 ? (
                    <ul className="divide-y divide-gray-200">
                        {targets.map(target => (
                            <li key={target.id} className="p-4 flex justify-between items-center hover:bg-gray-50 transition-colors">
                                <div className="flex-grow">
                                    <Link to={`/targets/${target.id}`} className="font-medium text-blue-600 hover:underline">
                                        {target.url}
                                    </Link>
                                    <p className="text-sm text-gray-500">
                                        {target.scans.length} scan(s) performed
                                    </p>
                                </div>
                                <div className="flex items-center space-x-2">
                                    <Link to={`/targets/${target.id}`} className="text-gray-500 hover:text-blue-600" title="View Details">
                                        <svg xmlns="http://www.w3.org/2000/svg" className="h-5 w-5" viewBox="0 0 20 20" fill="currentColor">
                                            <path d="M10 12a2 2 0 100-4 2 2 0 000 4z" />
                                            <path fillRule="evenodd" d="M.458 10C3.732 4.943 9.522 4.458 10 4.5c.478.042 6.268.443 9.542 5.5.026.048.026.104 0 .152-3.274 5.057-9.064 5.542-9.542 5.5-.478-.042-6.268-.443-9.542-5.5a.125.125 0 010-.152zM10 13a3 3 0 100-6 3 3 0 000 6z" clipRule="evenodd" />
                                        </svg>
                                    </Link>
                                    <button 
                                        onClick={() => handleDeleteTarget(target.id)}
                                        className="text-gray-500 hover:text-red-600 transition-colors"
                                        title="Delete Target"
                                    >
                                        <svg xmlns="http://www.w3.org/2000/svg" className="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="2">
                                          <path strokeLinecap="round" strokeLinejoin="round" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
                                        </svg>
                                    </button>
                                </div>
                            </li>
                        ))}
                    </ul>
                ) : (
                    <p className="p-4 text-gray-500">No targets found. Add a new one to begin scanning.</p>
                )}
            </div>
        </div>
    );
}

export default Dashboard;