import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { getTargets } from '../services/api';
import { format } from 'date-fns';

const DashboardPage = () => {
  const [targets, setTargets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const navigate = useNavigate();

  useEffect(() => {
    const fetchTargets = async () => {
      try {
        const response = await getTargets();
        setTargets(response.data);
      } catch (err) {
        setError('Failed to fetch targets. Is the backend running?');
        console.error(err);
      } finally {
        setLoading(false);
      }
    };
    fetchTargets();
  }, []);

  if (loading) return <div className="text-center mt-8">Loading targets...</div>;
  if (error) return <div className="text-center mt-8 text-red-500">{error}</div>;

  return (
    <div>
      <div className="flex justify-between items-center mb-6">
        <h1 className="text-3xl font-bold text-gray-900">Dashboard</h1>
        <Link
          to="/targets/new"
          className="bg-indigo-600 text-white px-4 py-2 rounded-md hover:bg-indigo-700"
        >
          + Add New Target
        </Link>
      </div>
      
      {targets.length === 0 ? (
        <div className="text-center py-12 bg-white rounded-lg shadow">
            <p className="text-gray-500">No targets found.</p>
            <p className="mt-2">
                <Link to="/targets/new" className="text-indigo-600 hover:underline">
                Add your first target
                </Link> to begin scanning.
            </p>
        </div>
      ) : (
        <div className="space-y-6">
          {targets.map(target => (
            <div key={target.id} className="bg-white p-6 rounded-lg shadow-md">
              <div className="flex justify-between items-start">
                <div>
                  <h2 className="text-xl font-semibold text-gray-800 break-all">{target.url}</h2>
                  <p className="text-sm text-gray-500">Target ID: {target.id}</p>
                </div>
                <button
                    onClick={() => navigate(`/scans/new/${target.id}`)}
                    className="bg-green-500 text-white px-4 py-2 rounded-md hover:bg-green-600 whitespace-nowrap"
                >
                    Scan Now
                </button>
              </div>
              <div className="mt-4">
                <h3 className="text-md font-semibold text-gray-700 mb-2">Recent Scans:</h3>
                {target.scans && target.scans.length > 0 ? (
                  <ul className="divide-y divide-gray-200">
                    {target.scans.slice(0, 5).map(scan => (
                      <li key={scan.id} className="py-2 flex justify-between items-center">
                        <Link to={`/scans/${scan.id}`} className="text-indigo-600 hover:underline">
                            Scan #{scan.id} - ({scan.profile})
                        </Link>
                        <span className={`px-2 py-1 text-xs font-semibold rounded-full ${
                            scan.status === 'COMPLETED' ? 'bg-green-100 text-green-800' :
                            scan.status === 'FAILED' ? 'bg-red-100 text-red-800' :
                            'bg-yellow-100 text-yellow-800 animate-pulse'
                        }`}>
                            {scan.status}
                        </span>
                        <span className="text-sm text-gray-500">
                            {format(new Date(scan.created_at), 'MMM dd, yyyy - HH:mm')}
                        </span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-sm text-gray-500 italic">No scans found for this target.</p>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

export default DashboardPage;