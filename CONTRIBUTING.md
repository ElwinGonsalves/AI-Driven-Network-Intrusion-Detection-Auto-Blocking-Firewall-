# Contributing to Network Security Project

Thank you for your interest in contributing! This document provides guidelines for contributing to the project.

## Code of Conduct

- Be respectful and constructive in all discussions
- Use only for legal, authorized security testing
- No distribution of attack code for malicious purposes
- Respect privacy and confidentiality

## How to Contribute

### Reporting Bugs

1. **Search existing issues** to avoid duplicates
2. **Create a new issue** with:
   - Clear title describing the bug
   - Steps to reproduce
   - Expected vs actual behavior
   - Environment (Windows version, Python version, etc.)
   - Error messages or logs

### Suggesting Features

1. **Describe the feature** and its use case
2. **Explain the benefit** (performance, usability, security, etc.)
3. **Provide examples** if applicable
4. **Check if similar features exist**

### Pull Requests

1. **Fork the repository**
   ```bash
   git clone https://github.com/yourusername/NetworkSecurityProject.git
   cd NetworkSecurityProject
   ```

2. **Create a feature branch**
   ```bash
   git checkout -b feature/your-feature-name
   ```

3. **Make your changes**
   - Follow Python PEP 8 style guide
   - Add comments for complex logic
   - Include docstrings for functions
   - Write/update tests

4. **Test your changes**
   ```bash
   python -m pytest tests/
   ```

5. **Commit with clear messages**
   ```bash
   git commit -am "Add feature: descriptive message"
   ```

6. **Push to your fork**
   ```bash
   git push origin feature/your-feature-name
   ```

7. **Submit a Pull Request**
   - Link any related issues
   - Describe what you changed and why
   - Mention any breaking changes

## Development Setup

```powershell
# Clone repository
git clone https://github.com/yourusername/NetworkSecurityProject.git
cd NetworkSecurityProject

# Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install development dependencies
pip install -r requirements.txt
pip install pytest pytest-cov black pylint

# Run tests
python -m pytest tests/ -v

# Format code
black ids/ tests/ *.py

# Lint code
pylint ids/ app.py
```

## Code Style

- **Format:** Black (PEP 8)
- **Type hints:** Use where possible
- **Imports:** Use `from __future__ import annotations`
- **Max line length:** 88 characters (Black default)
- **Docstring style:** Google-style docstrings

### Example Code Style

```python
"""Module docstring describing purpose."""

from __future__ import annotations

import logging
from typing import Optional

logger = logging.getLogger(__name__)


def analyze_packet(packet_data: bytes) -> Optional[dict]:
    """
    Analyze network packet data.

    Args:
        packet_data: Raw packet bytes

    Returns:
        Dictionary with packet info or None if invalid

    Raises:
        ValueError: If packet is malformed
    """
    if not packet_data:
        return None

    # Your implementation here
    return {"protocol": "TCP", "size": len(packet_data)}
```

## Testing Guidelines

- Write tests for new features
- Ensure existing tests pass
- Test both happy path and edge cases
- Use descriptive test names

```bash
# Run all tests
python -m pytest

# Run with coverage
python -m pytest --cov=ids tests/

# Run specific test file
python -m pytest tests/test_detector.py -v
```

## Documentation

- Update README.md for user-facing changes
- Update ATTACK_DEMO.md for testing changes
- Add docstrings to all new functions
- Comment complex logic

## Areas for Contribution

### High Priority
- [ ] Additional detection rules (DNS tunneling, data exfiltration)
- [ ] Threat intelligence integration
- [ ] API improvements and documentation
- [ ] Dashboard UI enhancements
- [ ] Performance optimizations

### Medium Priority
- [ ] Support for other Windows versions
- [ ] Configuration file format improvements
- [ ] Additional logging backends
- [ ] Email/Slack alert integration
- [ ] Mobile dashboard

### Nice to Have
- [ ] Web UI for configuration management
- [ ] Attack simulation for WSL2
- [ ] GeoIP mapping for blocked IPs
- [ ] Machine learning model improvements
- [ ] Docker containerization

## Licensing

By contributing, you agree that your code will be licensed under the MIT License.

## Questions?

- Open an issue for questions
- Join discussions on existing issues
- Check the main README.md

---

Thank you for helping improve this project! 🙏
