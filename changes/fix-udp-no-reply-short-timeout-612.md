Fixed

- UDP endpoints that never receive a reply now retire after a short timeout instead of occupying the driver for the full 120s idle timeout.
