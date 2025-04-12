from rest_framework.throttling import UserRateThrottle

class ScrapingProtectionThrottle(UserRateThrottle):
    """Hard limit untuk mencegah scraping"""
    scope = 'scraping'
    rate = '5/second'  # Batasi 5 request per detik

    def allow_request(self, request, view):
        if self.rate is None:
            return True

        self.key = self.get_cache_key(request, view)
        if self.key is None:
            return True

        self.history = self.cache.get(self.key, [])
        self.now = self.timer()

        # Clean up old history
        while self.history and self.history[-1] <= self.now - self.duration:
            self.history.pop()

        if len(self.history) >= self.num_requests:
            return False

        return self.throttle_success()

    def wait(self):
        """Returns time until next request allowed"""
        return 30 * 60  # 30 minutes