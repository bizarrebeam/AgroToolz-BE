import requests
import time
import json
import asyncio
import aiohttp

async def test_scraping_protection():
    """Test rate limit dengan concurrent requests"""
    # Login dan dapatkan token
    login_url = "http://localhost:8000/api/auth/login/"
    login_data = {
        "email": "c45@gmail.com",
        "password": "Adelhidup2025!"
    }
    
    async with aiohttp.ClientSession() as session:
        # Login first
        async with session.post(login_url, json=login_data) as response:
            login_response = await response.json()
            token = login_response['access']

        # Set headers dengan token
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json"
        }
        
        # Buat 10 request secara bersamaan
        base_url = "http://localhost:8000/api/auth/users/"
        tasks = []
        for i in range(10):
            tasks.append(session.get(base_url, headers=headers))
            
        # Jalankan semua request secara bersamaan
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Check hasil
        for i, response in enumerate(responses, 1):
            if isinstance(response, Exception):
                print(f"Request {i}: Failed - {str(response)}")
            else:
                print(f"Request {i}: Status {response.status}")
                if response.status == 429:
                    print("Rate limit tercapai!")
                    retry_after = response.headers.get('Retry-After', 'No retry header')
                    print(f"Retry after: {retry_after}")

async def main():
    await test_scraping_protection()

if __name__ == "__main__":
    asyncio.run(main())