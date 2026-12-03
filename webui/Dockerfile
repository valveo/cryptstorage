# By digest: a tag can be moved to other content, a digest cannot (Dependabot proposes new ones)
FROM php:8.6-apache@sha256:17e914da4f48db2a395f3a9e69206cd311b2d8dfdebc802477a31a69a246ecff

# Enable HTTPS rewrite
RUN a2enmod rewrite ssl

# Copy source
COPY . /var/www/html/

# Set permissions
RUN chown -R www-data:www-data /var/www/html

# PHP session security
RUN echo "session.cookie_httponly = On"  >> /usr/local/etc/php/php.ini && \
    echo "session.cookie_secure = On"    >> /usr/local/etc/php/php.ini && \
    echo "session.use_strict_mode = On"  >> /usr/local/etc/php/php.ini && \
    echo "expose_php = Off"              >> /usr/local/etc/php/php.ini

EXPOSE 80
